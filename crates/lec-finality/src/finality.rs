//! Trailing BFT finality votes, Quorum Certificates and the finality book.

use crate::bootstrap::{BootstrapPolicy, HandoffOutcome};
use crate::validator::{ValidatorSnapshot, VALIDATOR_COMMITTEE_M};
use core::fmt;
use lec_crypto::redpallas;
use lec_primitives::constants::EPOCH_BLOCKS;
pub use lec_primitives::constants::FINALITY_LAG_BLOCKS;
use lec_primitives::hash;
use std::collections::BTreeMap;

/// Domain for the content digest of a finality vote (excludes signer index and signature).
pub const FINALITY_VOTE_DOMAIN: &str = "LEC-v1-finality-vote";
/// Domain for the per-signer signing message.
pub const FINALITY_VOTE_SIGN_DOMAIN: &str = "LEC-v1-finality-vote-sign";
/// Domain for the QUORUM CERTIFICATE aggregate transcript.
pub const QC_DOMAIN: &str = "LEC-v1-finality-qc";
/// Finality certificate digest domain.
pub const CERT_DIGEST_DOMAIN: &str = "LEC-v1-finality-cert-digest";

/// Vote phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum VotePhase {
    Prevote = 0,
    Precommit = 1,
}

impl VotePhase {
    pub const fn byte(self) -> u8 {
        match self {
            VotePhase::Prevote => 0,
            VotePhase::Precommit => 1,
        }
    }
}

/// Finality error taxonomy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FinalityError {
    /// Malformed / unsupported vote.
    InvalidVote(&'static str),
    /// Invalid validator set snapshot or root.
    ValidatorSet(&'static str),
    /// Signature verification failed.
    InvalidSignature,
    /// Vote is for a checkpoint that has not reached trailing depth 2.
    TrailingDepthNotMet {
        checkpoint_height: u64,
        tip_height: u64,
    },
    /// Epoch/checkpoint height mismatch.
    BadCheckpointHeight(&'static str),
    /// Votes with conflicting content cannot be assembled into one QC.
    ConflictingVotes,
    /// Equivocation: the same validator signed two conflicting checkpoints.
    EquivocationDetected,
    /// Certificate below quorum.
    QuorumNotMet { votes: u32, quorum: u32 },
    /// Certificate fails verification.
    InvalidCertificate(&'static str),
    /// Bootstrap key is no longer allowed (post-handoff) or wrong for epoch.
    BootstrapKeyRejected,
    /// Wrong snapshot type for bootstrap / normal epoch.
    WrongSnapshotType(&'static str),
    /// Certificate conflicts with the latest finalized checkpoint.
    ConflictingFinality,
    /// Certificate does not extend the latest finalized checkpoint.
    NotExtendingFinalized,
    /// Reorg attempt below the finalized height.
    FinalizedReorg {
        finalized_height: u64,
        target_height: u64,
    },
    /// Evidence is not a valid slashable equivocation.
    InvalidEvidence(&'static str),
    /// Internal storage/index error.
    Invariant(&'static str),
}

impl FinalityError {
    /// Consensus code.
    pub const fn code(&self) -> &'static str {
        match self {
            FinalityError::FinalizedReorg { .. } | FinalityError::BootstrapKeyRejected => "E-0703",
            FinalityError::InvalidSignature | FinalityError::InvalidVote(_) => "E-0701",
            _ => "E-0702",
        }
    }
}

impl fmt::Display for FinalityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FinalityError::InvalidVote(s) => write!(f, "E-0701: invalid finality vote: {s}"),
            FinalityError::ValidatorSet(s) => write!(f, "E-0702: validator set: {s}"),
            FinalityError::InvalidSignature => write!(f, "E-0701: invalid finality signature"),
            FinalityError::TrailingDepthNotMet {
                checkpoint_height,
                tip_height,
            } => write!(
                f,
                "E-0702: checkpoint {checkpoint_height} not trailing-deep enough at tip {tip_height}"
            ),
            FinalityError::BadCheckpointHeight(s) => write!(f, "E-0702: {s}"),
            FinalityError::ConflictingVotes => write!(f, "E-0702: conflicting finality votes"),
            FinalityError::EquivocationDetected => write!(f, "E-0702: equivocation detected"),
            FinalityError::QuorumNotMet { votes, quorum } => {
                write!(f, "E-0702: quorum {votes}/{quorum} not met")
            }
            FinalityError::InvalidCertificate(s) => {
                write!(f, "E-0702: invalid finality certificate: {s}")
            }
            FinalityError::BootstrapKeyRejected => {
                write!(f, "E-0703: bootstrap key rejected after handoff")
            }
            FinalityError::WrongSnapshotType(s) => write!(f, "E-0702: {s}"),
            FinalityError::ConflictingFinality => {
                write!(f, "E-0702: certificate conflicts with latest finality")
            }
            FinalityError::NotExtendingFinalized => {
                write!(f, "E-0702: certificate does not extend finalized checkpoint")
            }
            FinalityError::FinalizedReorg {
                finalized_height,
                target_height,
            } => write!(
                f,
                "E-0703: reorg to {target_height} below finalized height {finalized_height}"
            ),
            FinalityError::InvalidEvidence(s) => write!(f, "E-0702: invalid slash evidence: {s}"),
            FinalityError::Invariant(s) => write!(f, "E-0702: finality invariant: {s}"),
        }
    }
}

impl std::error::Error for FinalityError {}

/// Checkpoint height for an epoch.
pub const fn checkpoint_height(epoch: u32) -> u64 {
    epoch as u64 * EPOCH_BLOCKS
}

/// Eligible to vote only once tip height >= checkpoint + 2 (trailing depth).
pub fn checkpoint_eligible_for_vote(
    checkpoint_height: u64,
    tip_height: u64,
) -> Result<(), FinalityError> {
    if checkpoint_height == 0 {
        return Err(FinalityError::BadCheckpointHeight(
            "genesis checkpoint is not voted on",
        ));
    }
    if tip_height < checkpoint_height + FINALITY_LAG_BLOCKS {
        return Err(FinalityError::TrailingDepthNotMet {
            checkpoint_height,
            tip_height,
        });
    }
    Ok(())
}

/// Quorum helper `floor(2n/3)+1` (43 for 64).
pub fn quorum_for_active(active: u32) -> u32 {
    (2 * active) / 3 + 1
}

/// One finality vote (Blueprint §5.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalityVote {
    pub version: u16,
    pub network_id: u8,
    pub epoch: u32,
    pub round: u8,
    pub checkpoint_height: u64,
    pub checkpoint_hash: [u8; 32],
    pub parent_finalized_hash: [u8; 32],
    pub validator_set_root: [u8; 32],
    pub validator_index: u8,
    pub phase: VotePhase,
    pub sig: [u8; 64],
}

impl FinalityVote {
    /// Build the unsigned vote content.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        network_id: u8,
        epoch: u32,
        round: u8,
        checkpoint_hash: [u8; 32],
        parent_finalized_hash: [u8; 32],
        validator_set_root: [u8; 32],
        validator_index: u8,
        phase: VotePhase,
    ) -> Self {
        FinalityVote {
            version: 1,
            network_id,
            epoch,
            round,
            checkpoint_height: checkpoint_height(epoch),
            checkpoint_hash,
            parent_finalized_hash,
            validator_set_root,
            validator_index,
            phase,
            sig: [0u8; 64],
        }
    }

    /// Content digest (excludes `validator_index` and `sig`), shared by all signers.
    pub fn vote_digest(&self) -> [u8; 32] {
        let version = self.version.to_le_bytes();
        let round = [self.round];
        let cp_height = self.checkpoint_height.to_le_bytes();
        let phase = [self.phase.byte()];
        hash::domain_hash(
            FINALITY_VOTE_DOMAIN,
            &[
                &version,
                &[self.network_id],
                &self.epoch.to_le_bytes(),
                &round,
                &cp_height,
                &self.checkpoint_hash,
                &self.parent_finalized_hash,
                &self.validator_set_root,
                &phase,
            ],
        )
    }

    /// Per-signer message: `BLAKE3(D_VOTE_SIGN || vote_digest || validator_index)`.
    pub fn signing_message(&self) -> [u8; 32] {
        let d = self.vote_digest();
        hash::domain_hash(FINALITY_VOTE_SIGN_DOMAIN, &[&d, &[self.validator_index]])
    }

    /// Sign this vote with `signer` (the signer's pubkey must correspond to the index in
    /// the snapshot; the caller supplies `validator_index`).
    pub fn sign_with(
        &mut self,
        signer: &crate::validator::ValidatorSigner,
    ) -> Result<(), FinalityError> {
        let msg = self.signing_message();
        self.sig = signer.sign_message(&msg);
        Ok(())
    }

    /// Verify this vote against `snapshot` and the bootstrap policy.
    pub fn verify(
        &self,
        snapshot: &ValidatorSnapshot,
        policy: &BootstrapPolicy,
    ) -> Result<(), FinalityError> {
        if self.version != 1 {
            return Err(FinalityError::InvalidVote("unsupported vote version"));
        }
        if self.epoch == 0 {
            return Err(FinalityError::InvalidVote("epoch 0 has no checkpoint vote"));
        }
        if self.checkpoint_height != checkpoint_height(self.epoch) {
            return Err(FinalityError::BadCheckpointHeight(
                "checkpoint_height != epoch * 60",
            ));
        }
        if self.checkpoint_hash == [0u8; 32] {
            return Err(FinalityError::InvalidVote("zero checkpoint hash"));
        }
        if snapshot.epoch != self.epoch {
            return Err(FinalityError::InvalidVote("snapshot epoch != vote epoch"));
        }
        if snapshot.validator_set_root != self.validator_set_root {
            return Err(FinalityError::InvalidVote("validator_set_root mismatch"));
        }
        snapshot.validate_against_policy(policy)?;
        let member = snapshot
            .member(self.validator_index)
            .ok_or(FinalityError::InvalidVote("validator_index out of range"))?;
        if member.index != self.validator_index {
            return Err(FinalityError::Invariant("snapshot index ordering"));
        }
        if member.bootstrap && !policy.bootstrap_vote_authorized(&member.pubkey, self.epoch) {
            return Err(FinalityError::BootstrapKeyRejected);
        }
        let msg = self.signing_message();
        redpallas::verify(&member.pubkey, &msg, &self.sig)
            .map_err(|_| FinalityError::InvalidSignature)
    }
}

/// One validator signature inside a QC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatorSignature {
    pub validator_index: u8,
    pub sig: [u8; 64],
}

/// Quorum certificate (Blueprint §5.3 + explicit per-signer signatures for RedPallas).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumCertificate {
    pub network_id: u8,
    pub epoch: u32,
    pub round: u8,
    pub checkpoint_height: u64,
    pub checkpoint_hash: [u8; 32],
    pub parent_finalized_hash: [u8; 32],
    pub validator_set_root: [u8; 32],
    /// bit i = validator index i in the snapshot sorted by pubkey / admission order.
    pub signer_bitmap: u64,
    /// Content digest of the Precommit votes (excludes signer index/signature).
    pub vote_digest: [u8; 32],
    /// Exact RedPallas signatures, sorted by validator_index.
    pub signatures: Vec<ValidatorSignature>,
    /// Binding aggregate transcript: `BLAKE3(D_QC || vote_digest || bitmap ||
    /// concat(sig_i))`. (RedPallas signatures are not compressed; every signature is
    /// still individually verified against its bitmap slot.)
    pub aggregate_sig: [u8; 32],
}

impl QuorumCertificate {
    /// Canonical certificate digest used by headers/storage.
    pub fn digest(&self) -> [u8; 32] {
        let mut parts: Vec<Vec<u8>> = Vec::with_capacity(9 + self.signatures.len());
        parts.push(vec![self.network_id]);
        parts.push(self.epoch.to_le_bytes().to_vec());
        parts.push(vec![self.round]);
        parts.push(self.checkpoint_height.to_le_bytes().to_vec());
        parts.push(self.checkpoint_hash.to_vec());
        parts.push(self.parent_finalized_hash.to_vec());
        parts.push(self.validator_set_root.to_vec());
        parts.push(self.signer_bitmap.to_le_bytes().to_vec());
        parts.push(self.vote_digest.to_vec());
        parts.push(self.aggregate_sig.to_vec());
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
        hash::domain_hash(CERT_DIGEST_DOMAIN, &refs)
    }

    /// Bitmap popcount.
    pub fn signer_count(&self) -> u32 {
        self.signer_bitmap.count_ones()
    }
}

fn aggregate_transcript(
    vote_digest: &[u8; 32],
    bitmap: u64,
    sigs: &[ValidatorSignature],
) -> [u8; 32] {
    let bitmap_bytes = bitmap.to_le_bytes();
    let mut parts: Vec<Vec<u8>> = Vec::with_capacity(2 + sigs.len());
    parts.push(vote_digest.to_vec());
    parts.push(bitmap_bytes.to_vec());
    for s in sigs {
        let mut b = Vec::with_capacity(65);
        b.push(s.validator_index);
        b.extend_from_slice(&s.sig);
        parts.push(b);
    }
    let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
    hash::domain_hash(QC_DOMAIN, &refs)
}

/// Assemble a QC from Precommit votes. Returns `Ok(None)` when the unique valid signer
/// count is below quorum. Votes must all be Precommits for the same content.
pub fn assemble_certificate(
    votes: &[FinalityVote],
    snapshot: &ValidatorSnapshot,
    policy: &BootstrapPolicy,
) -> Result<Option<QuorumCertificate>, FinalityError> {
    if votes.is_empty() {
        return Ok(None);
    }
    let mut content_digest: Option<[u8; 32]> = None;
    let mut unique: BTreeMap<u8, [u8; 64]> = BTreeMap::new();
    for v in votes {
        if v.phase != VotePhase::Precommit {
            return Err(FinalityError::InvalidVote(
                "QC may only aggregate Precommit votes",
            ));
        }
        v.verify(snapshot, policy)?;
        let d = v.vote_digest();
        match content_digest {
            None => content_digest = Some(d),
            Some(prev) if prev != d => return Err(FinalityError::ConflictingVotes),
            Some(_) => {}
        }
        match unique.get(&v.validator_index) {
            Some(existing) if existing != &v.sig => {
                // Same content digest, different signature (e.g. non-deterministic
                // nonce) is not equivocation; keep the first one deterministically.
            }
            Some(_) => {}
            None => {
                unique.insert(v.validator_index, v.sig);
            }
        }
    }
    let quorum = snapshot.quorum(policy);
    if unique.len() as u32 >= quorum {
        // ok
    } else {
        return Ok(None);
    }
    let mut bitmap: u64 = 0;
    let mut signatures: Vec<ValidatorSignature> = Vec::with_capacity(unique.len());
    for (index, sig) in unique {
        if index as usize >= VALIDATOR_COMMITTEE_M {
            return Err(FinalityError::InvalidVote("validator_index >= 64"));
        }
        bitmap |= 1u64 << index;
        signatures.push(ValidatorSignature {
            validator_index: index,
            sig,
        });
    }
    let first = &votes[0];
    let vote_digest = content_digest.ok_or(FinalityError::InvalidCertificate("no content"))?;
    let aggregate_sig = aggregate_transcript(&vote_digest, bitmap, &signatures);
    Ok(Some(QuorumCertificate {
        network_id: first.network_id,
        epoch: first.epoch,
        round: first.round,
        checkpoint_height: first.checkpoint_height,
        checkpoint_hash: first.checkpoint_hash,
        parent_finalized_hash: first.parent_finalized_hash,
        validator_set_root: first.validator_set_root,
        signer_bitmap: bitmap,
        vote_digest,
        signatures,
        aggregate_sig,
    }))
}

/// Verify a Quorum Certificate against `snapshot` and `policy`.
pub fn verify_certificate(
    cert: &QuorumCertificate,
    snapshot: &ValidatorSnapshot,
    policy: &BootstrapPolicy,
) -> Result<(), FinalityError> {
    if cert.epoch == 0 {
        return Err(FinalityError::InvalidCertificate("epoch 0"));
    }
    if cert.checkpoint_height != checkpoint_height(cert.epoch) {
        return Err(FinalityError::BadCheckpointHeight(
            "cert checkpoint_height != epoch * 60",
        ));
    }
    if cert.checkpoint_hash == [0u8; 32] {
        return Err(FinalityError::InvalidCertificate("zero checkpoint hash"));
    }
    if snapshot.epoch != cert.epoch {
        return Err(FinalityError::InvalidCertificate(
            "snapshot epoch != certificate epoch",
        ));
    }
    if snapshot.validator_set_root != cert.validator_set_root {
        return Err(FinalityError::InvalidCertificate(
            "validator_set_root mismatch",
        ));
    }
    snapshot.validate_against_policy(policy)?;
    let quorum = snapshot.quorum(policy);
    if cert.signer_count() < quorum {
        return Err(FinalityError::QuorumNotMet {
            votes: cert.signer_count(),
            quorum,
        });
    }
    if snapshot.len() < 64 && (cert.signer_bitmap >> snapshot.len()) != 0 {
        return Err(FinalityError::InvalidCertificate(
            "bitmap has bits outside snapshot",
        ));
    }
    if cert.signatures.len() != cert.signer_count() as usize {
        return Err(FinalityError::InvalidCertificate(
            "signature count != bitmap popcount",
        ));
    }
    // Recompute content digest from certificate fields (phase = Precommit, network_id
    // explicitly carried by the QC) and require exact equality with `vote_digest`.
    let template = FinalityVote {
        version: 1,
        network_id: cert.network_id,
        epoch: cert.epoch,
        round: cert.round,
        checkpoint_height: cert.checkpoint_height,
        checkpoint_hash: cert.checkpoint_hash,
        parent_finalized_hash: cert.parent_finalized_hash,
        validator_set_root: cert.validator_set_root,
        validator_index: 0,
        phase: VotePhase::Precommit,
        sig: [0u8; 64],
    };
    if template.vote_digest() != cert.vote_digest {
        return Err(FinalityError::InvalidCertificate(
            "vote_digest != canonical certificate content",
        ));
    }
    let mut prev_index: Option<u8> = None;
    for s in &cert.signatures {
        let index = s.validator_index;
        if prev_index.map(|p| index <= p).unwrap_or(false) {
            return Err(FinalityError::InvalidCertificate(
                "signatures not strictly sorted",
            ));
        }
        prev_index = Some(index);
        if index as usize >= snapshot.len() {
            return Err(FinalityError::InvalidCertificate(
                "signature index out of range",
            ));
        }
        if (cert.signer_bitmap >> index) & 1 == 0 {
            return Err(FinalityError::InvalidCertificate(
                "signature index not in bitmap",
            ));
        }
        let member = &snapshot.members[index as usize];
        if member.bootstrap && !policy.bootstrap_vote_authorized(&member.pubkey, cert.epoch) {
            return Err(FinalityError::BootstrapKeyRejected);
        }
        let msg = hash::domain_hash(FINALITY_VOTE_SIGN_DOMAIN, &[&cert.vote_digest, &[index]]);
        redpallas::verify(&member.pubkey, &msg, &s.sig)
            .map_err(|_| FinalityError::InvalidSignature)?;
    }
    let expected_agg =
        aggregate_transcript(&cert.vote_digest, cert.signer_bitmap, &cert.signatures);
    if expected_agg != cert.aggregate_sig {
        return Err(FinalityError::InvalidCertificate(
            "aggregate_sig transcript mismatch",
        ));
    }
    Ok(())
}

/// Latest finalized checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalityCheckpoint {
    pub epoch: u32,
    pub height: u64,
    pub hash: [u8; 32],
    pub parent_finalized_hash: [u8; 32],
    pub validator_set_root: [u8; 32],
    pub certificate_digest: [u8; 32],
}

/// Persisted finality book: finalized checkpoint, certificates, bootstrap policy and
/// observed precommits for equivocation detection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalityBook {
    pub network_id: u8,
    pub genesis_hash: [u8; 32],
    pub policy: BootstrapPolicy,
    pub finalized: Option<FinalityCheckpoint>,
    pub certificates: BTreeMap<u32, QuorumCertificate>,
    /// Observed valid Precommit votes, used to detect double-vote evidence.
    pub observed_precommits: Vec<FinalityVote>,
    /// Last epoch at which handoff was evaluated.
    pub last_handoff_epoch: Option<u32>,
}

impl FinalityBook {
    /// New book anchored at `genesis_hash`.
    pub fn new(network_id: u8, genesis_hash: [u8; 32], policy: BootstrapPolicy) -> Self {
        FinalityBook {
            network_id,
            genesis_hash,
            policy,
            finalized: None,
            certificates: BTreeMap::new(),
            observed_precommits: Vec::new(),
            last_handoff_epoch: None,
        }
    }

    /// Latest finalized checkpoint (if any).
    pub fn latest_finalized(&self) -> Option<&FinalityCheckpoint> {
        self.finalized.as_ref()
    }

    /// Finalized height (genesis = 0 if no certificate yet).
    pub fn finalized_height(&self) -> u64 {
        self.finalized.as_ref().map(|f| f.height).unwrap_or(0)
    }

    /// Execute the epoch-boundary bootstrap handoff check. `bonded_validators` is the
    /// count of active validators with bond `>= B_val` (excluding bootstrap keys without
    /// a normal bond). Returns the outcome and updates `policy`.
    pub fn evaluate_bootstrap_handoff(
        &mut self,
        epoch: u32,
        bonded_validators: usize,
    ) -> HandoffOutcome {
        let outcome = self.policy.evaluate_handoff(epoch, bonded_validators);
        self.last_handoff_epoch = Some(epoch);
        outcome
    }

    /// Record a Precommit vote; if it conflicts with a previously observed Precommit by
    /// the same validator in the same epoch/round, returns `SlashEvidence`.
    pub fn record_precommit(
        &mut self,
        vote: FinalityVote,
        snapshot: &ValidatorSnapshot,
        policy: &BootstrapPolicy,
    ) -> Result<Option<crate::slash::SlashEvidence>, FinalityError> {
        if vote.phase != VotePhase::Precommit {
            return Err(FinalityError::InvalidVote("not a Precommit"));
        }
        vote.verify(snapshot, policy)?;
        for prev in &self.observed_precommits {
            if prev.epoch == vote.epoch
                && prev.round == vote.round
                && prev.validator_index == vote.validator_index
                && prev.checkpoint_hash != vote.checkpoint_hash
            {
                return Ok(Some(crate::slash::SlashEvidence::DoubleVote {
                    first: prev.clone(),
                    second: vote,
                }));
            }
        }
        self.observed_precommits.push(vote);
        Ok(None)
    }

    /// Verify and insert a certificate into the finality book, enforcing sticky finality:
    /// * certificate must be valid and meet quorum;
    /// * it must extend the latest finalized checkpoint (`parent_finalized_hash`);
    /// * conflicting finality at the same/earlier epoch is rejected.
    ///
    /// Returns `Ok(true)` if this advanced finality, `Ok(false)` if it is an exact
    /// duplicate of the latest finalized checkpoint.
    pub fn insert_certificate(
        &mut self,
        cert: &QuorumCertificate,
        snapshot: &ValidatorSnapshot,
    ) -> Result<bool, FinalityError> {
        let policy = self.policy.clone();
        // F-1: bind the certificate to this chain's network id (cross-network replay).
        if cert.network_id != self.network_id {
            return Err(FinalityError::InvalidCertificate(
                "certificate network_id != book network_id",
            ));
        }
        verify_certificate(cert, snapshot, &policy)?;
        if let Some(fin) = &self.finalized {
            if cert.epoch < fin.epoch {
                return Err(FinalityError::ConflictingFinality);
            }
            if cert.epoch == fin.epoch {
                if cert.checkpoint_hash == fin.hash {
                    return Ok(false);
                }
                return Err(FinalityError::ConflictingFinality);
            }
            if cert.parent_finalized_hash != fin.hash {
                return Err(FinalityError::NotExtendingFinalized);
            }
        } else if cert.parent_finalized_hash != self.genesis_hash {
            return Err(FinalityError::NotExtendingFinalized);
        }
        let digest = cert.digest();
        self.finalized = Some(FinalityCheckpoint {
            epoch: cert.epoch,
            height: cert.checkpoint_height,
            hash: cert.checkpoint_hash,
            parent_finalized_hash: cert.parent_finalized_hash,
            validator_set_root: cert.validator_set_root,
            certificate_digest: digest,
        });
        self.certificates.insert(cert.epoch, cert.clone());
        Ok(true)
    }

    /// Reject any reorg whose target height is below the finalized height.
    pub fn check_reorg_target(&self, target_height: u64) -> Result<(), FinalityError> {
        let fin = self.finalized_height();
        if target_height < fin {
            return Err(FinalityError::FinalizedReorg {
                finalized_height: fin,
                target_height,
            });
        }
        Ok(())
    }

    /// Sticky fork choice wrapper using the current finalized checkpoint.
    pub fn choose_fork(
        &self,
        current: &crate::fork::ChainHead,
        candidate: &crate::fork::ChainHead,
    ) -> crate::fork::ForkChoice {
        crate::fork::sticky_fork_choice(current, candidate, self.finalized.as_ref())
    }

    /// Debug helper: redacted secret check (never logs key bytes).
    #[allow(dead_code)]
    pub fn debug_fingerprint(&self) -> String {
        let mut h = blake3::Hasher::new();
        h.update(b"LEC-v1-finality-book-debug");
        h.update(&self.genesis_hash);
        hex::encode(&h.finalize().as_bytes()[..8])
    }
}
