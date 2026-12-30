//! Optional **ASP / PPOI plugin** — off-consensus, decoupled from the permissionless core.
//!
//! * Labels are committed as **`Poseidon(label)` leaves** using only the four allowed
//!   Poseidon domain tags (no fifth instruction); the set root is a depth-32 Poseidon
//!   tree (`NoteCommitmentTree::from_leaves`).
//! * `AW-L-01` — the ASP keeps **`N_ASP = 16` recent set roots** and publishes a new root
//!   at most **once per hour**; roots expire after `root_expiry ≤ 24 h` (`AW-M-02`).
//! * `AW-L-03` — `MAX_RELAYER_FEE_BPS = 500`: `501 bps` is rejected (`RelayerFeeTooHigh`).
//! * **Ragequit is verified by a separate [`RagequitVerifier`]** that holds no reference
//!   to any ASP policy/root/attestation: removing or disabling the ASP (clearing all
//!   roots/attestations) can never block a ragequit. A ragequit reveals label/owner but
//!   registers the owner nullifier, so it can never double-spend.
//! * PPOI is an off-chain label/score on a `commitment`/`label` — never PII.

use crate::error::ComplianceError;
use lec_crypto::field::fp_to_repr;
use lec_crypto::poseidon::{hash, DomainTag};
use lec_primitives::constants::ANCHOR_MAX_AGE_SECONDS;
use pasta_curves::Fp;
use std::collections::{BTreeMap, HashSet, VecDeque};

/// Number of recent ASP set roots retained (`AW-L-01`).
pub const N_ASP_ROOTS: usize = 16;
/// Minimum interval between ASP root updates (1/hour, `AW-L-01`).
pub const ASP_ROOT_UPDATE_INTERVAL_SECONDS: u64 = 3_600;
/// Maximum ASP root expiry (24 h, same bound as `AW-M-02` anchor age).
pub const ASP_ROOT_EXPIRY_MAX_SECONDS: u64 = ANCHOR_MAX_AGE_SECONDS;
/// Default ASP window (look-back for deposits being attested).
pub const ASP_WINDOW_SECONDS: u64 = ANCHOR_MAX_AGE_SECONDS;
/// Hard cap on the relayer fee (`AW-L-03`).
pub const MAX_RELAYER_FEE_BPS: u32 = 500;

/// Off-consensus ASP policy (never written on-chain, contains no PII).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AspPolicy {
    pub asp_id: String,
    pub policy_version: u32,
    pub scope: String,
    pub set_root: [u8; 32],
    /// Seconds a published root stays valid (`≤ 24 h`).
    pub root_expiry_seconds: u64,
    /// Minimum deposit age (seconds) before it can be attested.
    pub min_deposit_age_seconds: u64,
    /// Relayer fee in bps (`≤ MAX_RELAYER_FEE_BPS = 500`).
    pub relayer_fee_bps: u32,
}

impl AspPolicy {
    pub fn validate(&self) -> Result<(), ComplianceError> {
        if self.asp_id.is_empty() || self.asp_id.len() > 128 {
            return Err(ComplianceError::InvalidPolicy("invalid asp_id"));
        }
        if self.policy_version == 0 {
            return Err(ComplianceError::InvalidPolicy("policy_version must be ≥ 1"));
        }
        if self.root_expiry_seconds == 0 || self.root_expiry_seconds > ASP_ROOT_EXPIRY_MAX_SECONDS {
            return Err(ComplianceError::InvalidPolicy(
                "root_expiry must be within (0, 24 h]",
            ));
        }
        if self.relayer_fee_bps > MAX_RELAYER_FEE_BPS {
            return Err(ComplianceError::RelayerFeeTooHigh {
                fee_bps: self.relayer_fee_bps,
            });
        }
        if self.set_root.iter().all(|b| *b == 0) {
            return Err(ComplianceError::InvalidPolicy("zero set_root"));
        }
        Ok(())
    }
}

/// `Poseidon(label)` leaf using the allowed `DomainTag::Nct` (no fifth Poseidon tag).
///
/// The label bytes are first compressed with BLAKE3 (outside the circuit) into a canonical
/// `Fp`, then absorbed with a domain prefix through the existing Poseidon permutation.
pub fn poseidon_label_leaf(label: &[u8]) -> [u8; 32] {
    let h1 = lec_primitives::hash::domain_hash("LEC-asp-label", &[label]);
    let h2 = lec_primitives::hash::domain_hash("LEC-asp-label-2", &[label, &h1]);
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(&h1);
    wide[32..].copy_from_slice(&h2);
    let label_fp = lec_crypto::field::fp_from_uniform_bytes(&wide);
    fp_to_repr(hash(DomainTag::Nct, &[Fp::from(0x0041_5350_u64), label_fp]))
}

/// Root ring entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AspRootEntry {
    pub root: [u8; 32],
    pub published_at: u64,
    pub expires_at: u64,
}

/// Attestation status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttestationStatus {
    Approved = 1,
    Denied = 2,
}

/// Ed25519-signed ASP attestation over a label/commitment (never PII).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attestation {
    pub asp_id: String,
    pub policy_version: u32,
    pub set_root: [u8; 32],
    /// `Poseidon(label)` leaf (32 B).
    pub label_leaf: [u8; 32],
    pub status: AttestationStatus,
    pub issued_at: u64,
    pub expires_at: u64,
    pub signature: Vec<u8>,
}

const D_ATTEST: &str = "LEC-v1-asp-attestation";

impl Attestation {
    pub fn digest(&self) -> [u8; 32] {
        lec_primitives::hash::domain_hash(
            D_ATTEST,
            &[
                self.asp_id.as_bytes(),
                &self.policy_version.to_le_bytes(),
                &self.set_root,
                &self.label_leaf,
                &[self.status as u8],
                &self.issued_at.to_le_bytes(),
                &self.expires_at.to_le_bytes(),
            ],
        )
    }

    pub fn sign(&mut self, key: &ed25519_dalek::SigningKey) {
        use ed25519_dalek::Signer;
        self.signature = key.sign(&self.digest()).to_bytes().to_vec();
    }

    pub fn verify(&self, key: &ed25519_dalek::VerifyingKey) -> Result<(), ComplianceError> {
        use ed25519_dalek::Signature;
        let bytes: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| ComplianceError::InvalidAttestation("signature length"))?;
        key.verify_strict(&self.digest(), &Signature::from_bytes(&bytes))
            .map_err(|_| ComplianceError::InvalidAttestation("bad ed25519 signature"))
    }
}

/// PPOI score on a label/commitment (off-chain, not PII).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PpoiScore {
    pub label_leaf: [u8; 32],
    pub score: u16,
    pub updated_at: u64,
    pub source: String,
}

/// Deposit entry (label → deposit).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AspDeposit {
    pub label_leaf: [u8; 32],
    pub commitment: [u8; 32],
    pub owner_nullifier: [u8; 32],
    pub deposited_at: u64,
    pub deposit_height: u64,
    pub amount_lem: u64,
}

/// Ragequit transaction (guaranteed exit without any attestation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RagequitTx {
    pub deposit_commitment: [u8; 32],
    /// Revealed label leaf (the exit reveals the label/owner).
    pub label_leaf: [u8; 32],
    /// Revealed owner nullifier (registered on exit → no double-spend).
    pub owner_nullifier: [u8; 32],
    pub relayer_fee_bps: u32,
    pub relayer_id: Option<[u8; 32]>,
    pub created_at: u64,
}

/// ASP verifier (opt-in policy gate for the plugin path only). Holds **no** ragequit logic.
pub struct AspVerifier<'a> {
    pub policy: &'a AspPolicy,
    pub recent_roots: &'a [AspRootEntry],
    pub attestation_key: &'a ed25519_dalek::VerifyingKey,
    pub now: u64,
}

impl<'a> AspVerifier<'a> {
    /// Check that `root` is one of the `N_ASP = 16` recent roots and not expired.
    pub fn verify_root(&self, root: &[u8; 32]) -> Result<&AspRootEntry, ComplianceError> {
        if self.recent_roots.len() > N_ASP_ROOTS {
            return Err(ComplianceError::AspRootExpired);
        }
        let entry = self
            .recent_roots
            .iter()
            .rev()
            .take(N_ASP_ROOTS)
            .find(|e| &e.root == root)
            .ok_or(ComplianceError::AspRootExpired)?;
        if self.now >= entry.expires_at {
            return Err(ComplianceError::AspRootExpired);
        }
        if entry.expires_at.saturating_sub(entry.published_at) > ASP_ROOT_EXPIRY_MAX_SECONDS {
            return Err(ComplianceError::AspRootExpired);
        }
        Ok(entry)
    }

    /// Verify an attestation signature, freshness and root binding.
    pub fn verify_attestation(&self, att: &Attestation) -> Result<(), ComplianceError> {
        if att.asp_id != self.policy.asp_id || att.policy_version != self.policy.policy_version {
            return Err(ComplianceError::InvalidAttestation(
                "asp id / policy version mismatch",
            ));
        }
        if self.now < att.issued_at || self.now > att.expires_at {
            return Err(ComplianceError::InvalidAttestation("attestation expired"));
        }
        self.verify_root(&att.set_root)?;
        att.verify(self.attestation_key)
    }

    /// Policy decision for a label leaf under a set root with an attestation.
    pub fn evaluate(
        &self,
        label_leaf: &[u8; 32],
        set_root: &[u8; 32],
        attestation: &Attestation,
    ) -> Result<AttestationStatus, ComplianceError> {
        self.verify_root(set_root)?;
        self.verify_attestation(attestation)?;
        if &attestation.set_root != set_root || &attestation.label_leaf != label_leaf {
            return Err(ComplianceError::InvalidAttestation(
                "attestation binding mismatch",
            ));
        }
        Ok(attestation.status)
    }
}

/// **Independent** ragequit verifier — never touches ASP policy, roots or attestations.
pub struct RagequitVerifier {
    pub now: u64,
}

impl RagequitVerifier {
    pub fn new(now: u64) -> Self {
        RagequitVerifier { now }
    }

    /// Verify a ragequit against the deposit and the registered nullifier set.
    pub fn verify(
        &self,
        rq: &RagequitTx,
        deposit: &AspDeposit,
        used_nullifiers: &HashSet<[u8; 32]>,
    ) -> Result<(), ComplianceError> {
        if rq.relayer_fee_bps > MAX_RELAYER_FEE_BPS {
            return Err(ComplianceError::RelayerFeeTooHigh {
                fee_bps: rq.relayer_fee_bps,
            });
        }
        if rq.deposit_commitment != deposit.commitment {
            return Err(ComplianceError::InvalidRagequit("commitment mismatch"));
        }
        if rq.label_leaf != deposit.label_leaf || rq.owner_nullifier != deposit.owner_nullifier {
            return Err(ComplianceError::InvalidRagequit("label/owner mismatch"));
        }
        if rq.owner_nullifier.iter().all(|b| *b == 0) {
            return Err(ComplianceError::InvalidRagequit("zero owner nullifier"));
        }
        if used_nullifiers.contains(&rq.owner_nullifier) {
            return Err(ComplianceError::InvalidRagequit(
                "nullifier already spent (double-spend)",
            ));
        }
        let _ = self.now;
        Ok(())
    }
}

/// ASP plugin state (a standalone, off-consensus service).
pub struct AspPlugin {
    pub policy: AspPolicy,
    pub attestation_key: ed25519_dalek::SigningKey,
    pub recent_roots: VecDeque<AspRootEntry>,
    pub last_root_update_at: Option<u64>,
    pub deposits: BTreeMap<[u8; 32], AspDeposit>,
    pub attestations: Vec<Attestation>,
    pub ppoi: BTreeMap<[u8; 32], PpoiScore>,
    pub ragequit_nullifiers: HashSet<[u8; 32]>,
    pub window_seconds: u64,
    pub enabled: bool,
}

impl AspPlugin {
    pub fn new(
        policy: AspPolicy,
        attestation_key: ed25519_dalek::SigningKey,
    ) -> Result<Self, ComplianceError> {
        policy.validate()?;
        let mut recent_roots = VecDeque::new();
        recent_roots.push_back(AspRootEntry {
            root: policy.set_root,
            published_at: 0,
            expires_at: u64::MAX,
        });
        Ok(AspPlugin {
            policy,
            attestation_key,
            recent_roots,
            last_root_update_at: None,
            deposits: BTreeMap::new(),
            attestations: Vec::new(),
            ppoi: BTreeMap::new(),
            ragequit_nullifiers: HashSet::new(),
            window_seconds: ASP_WINDOW_SECONDS,
            enabled: true,
        })
    }

    /// Register a deposit; returns its `Poseidon(label)` leaf.
    pub fn register_deposit(
        &mut self,
        label: &[u8],
        commitment: [u8; 32],
        owner_nullifier: [u8; 32],
        amount_lem: u64,
        deposited_at: u64,
        deposit_height: u64,
    ) -> Result<AspDeposit, ComplianceError> {
        if owner_nullifier.iter().all(|b| *b == 0) {
            return Err(ComplianceError::InvalidPolicy("zero owner nullifier"));
        }
        let label_leaf = poseidon_label_leaf(label);
        let d = AspDeposit {
            label_leaf,
            commitment,
            owner_nullifier,
            deposited_at,
            deposit_height,
            amount_lem,
        };
        self.deposits.insert(commitment, d.clone());
        Ok(d)
    }

    /// Current set root over all deposit label leaves (depth-32 Poseidon tree).
    pub fn current_set_root(&self) -> Result<[u8; 32], ComplianceError> {
        let leaves: Vec<[u8; 32]> = self.deposits.values().map(|d| d.label_leaf).collect();
        if leaves.is_empty() {
            return Ok(lec_state::merkle::NoteCommitmentTree::new().root());
        }
        let tree = lec_state::merkle::NoteCommitmentTree::from_leaves(&leaves)
            .map_err(|_| ComplianceError::InvalidPolicy("set root build failed"))?;
        Ok(tree.root())
    }

    /// Publish a new set root (`AW-L-01`: at most 1/hour, `N_ASP = 16` recent roots, expiry ≤25h).
    pub fn publish_root(
        &mut self,
        root: [u8; 32],
        now: u64,
    ) -> Result<AspRootEntry, ComplianceError> {
        if let Some(last) = self.last_root_update_at {
            if now < last.saturating_add(ASP_ROOT_UPDATE_INTERVAL_SECONDS) {
                return Err(ComplianceError::AspRateLimited);
            }
        }
        let expires_at = now + self.policy.root_expiry_seconds;
        let entry = AspRootEntry {
            root,
            published_at: now,
            expires_at,
        };
        while self.recent_roots.len() >= N_ASP_ROOTS {
            self.recent_roots.pop_front();
        }
        self.recent_roots.push_back(entry.clone());
        self.last_root_update_at = Some(now);
        self.policy.set_root = root;
        Ok(entry)
    }

    /// Issue a signed attestation for a deposit label (requires `min_deposit_age_seconds`).
    pub fn attest(
        &mut self,
        deposit_commitment: &[u8; 32],
        status: AttestationStatus,
        now: u64,
        ttl_seconds: u64,
    ) -> Result<Attestation, ComplianceError> {
        let dep = self
            .deposits
            .get(deposit_commitment)
            .ok_or(ComplianceError::InvalidAttestation("unknown deposit"))?
            .clone();
        if now < dep.deposited_at + self.policy.min_deposit_age_seconds {
            return Err(ComplianceError::InvalidAttestation("deposit too young"));
        }
        // The deposit must fall inside the ASP window (look-back).
        if now > dep.deposited_at + self.window_seconds + self.policy.min_deposit_age_seconds {
            return Err(ComplianceError::InvalidAttestation(
                "deposit outside ASP window",
            ));
        }
        let ttl = ttl_seconds.min(self.policy.root_expiry_seconds).max(1);
        let mut att = Attestation {
            asp_id: self.policy.asp_id.clone(),
            policy_version: self.policy.policy_version,
            set_root: self.policy.set_root,
            label_leaf: dep.label_leaf,
            status,
            issued_at: now,
            expires_at: now + ttl,
            signature: Vec::new(),
        };
        att.sign(&self.attestation_key);
        self.attestations.push(att.clone());
        Ok(att)
    }

    /// Verify an attestation using an explicit verifier snapshot.
    pub fn verify_attestation(&self, att: &Attestation, now: u64) -> Result<(), ComplianceError> {
        if !self.enabled {
            return Err(ComplianceError::AspRootExpired);
        }
        let key = self.attestation_key.verifying_key();
        let roots: Vec<AspRootEntry> = self.recent_roots.iter().cloned().collect();
        let v = AspVerifier {
            policy: &self.policy,
            recent_roots: &roots,
            attestation_key: &key,
            now,
        };
        v.verify_attestation(att)
    }

    /// Set an off-chain PPOI score for a label leaf (no PII).
    pub fn set_ppoi(&mut self, label_leaf: [u8; 32], score: u16, source: &str, now: u64) {
        self.ppoi.insert(
            label_leaf,
            PpoiScore {
                label_leaf,
                score: score.min(1000),
                updated_at: now,
                source: source.to_string(),
            },
        );
    }

    /// Start a ragequit for a deposit (no attestation required). The independent
    /// [`RagequitVerifier`] checks it; the owner nullifier is registered on success.
    pub fn ragequit(
        &mut self,
        deposit_commitment: &[u8; 32],
        relayer_fee_bps: u32,
        relayer_id: Option<[u8; 32]>,
        now: u64,
    ) -> Result<(RagequitTx, [u8; 32]), ComplianceError> {
        let dep = self
            .deposits
            .get(deposit_commitment)
            .ok_or(ComplianceError::InvalidRagequit("unknown deposit"))?
            .clone();
        let rq = RagequitTx {
            deposit_commitment: *deposit_commitment,
            label_leaf: dep.label_leaf,
            owner_nullifier: dep.owner_nullifier,
            relayer_fee_bps,
            relayer_id,
            created_at: now,
        };
        RagequitVerifier::new(now).verify(&rq, &dep, &self.ragequit_nullifiers)?;
        self.ragequit_nullifiers.insert(dep.owner_nullifier);
        Ok((rq, dep.owner_nullifier))
    }

    /// Disable the ASP plugin (simulates removal of the ASP from the deployment).
    pub fn disable(&mut self) {
        self.enabled = false;
        self.recent_roots.clear();
        self.attestations.clear();
        self.policy.set_root = [0u8; 32];
    }
}
