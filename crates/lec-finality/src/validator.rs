//! Validator committee snapshots (equal weight, top 64, `B_val = 2,500 LEC`) and
//! RedPallas validator signers.

use crate::bootstrap::{BootstrapPolicy, BOOTSTRAP_VALIDATOR_COUNT};
use crate::finality::FinalityError;
use core::fmt;
use lec_crypto::field::{fq_from_uniform_bytes, fq_to_repr, point_to_bytes, scalar_mul_base};
use lec_crypto::redpallas;
use lec_primitives::constants::{B_VAL_LEM, VALIDATOR_COUNT_M};
use lec_primitives::hash;
use pasta_curves::Fq;

/// Maximum equal-weight committee size.
pub const VALIDATOR_COMMITTEE_M: usize = VALIDATOR_COUNT_M as usize;
/// Full-committee quorum `floor(2*64/3)+1 = 43`.
pub const VALIDATOR_QUORUM_FULL: u32 = 43;
/// Domain for the validator-set root.
pub const D_VALIDATOR_SET: &str = "LEC-v1-validator-set";

/// Candidate validator input for snapshot selection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorCandidate {
    pub pubkey: [u8; 32],
    pub bond_lem: u64,
    pub registration_height: u64,
    pub activation_epoch: u32,
    pub tombstone: bool,
}

/// One member of a finality snapshot. `index` is the stable 0..n position used in
/// `signer_bitmap: u64`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorMember {
    pub index: u8,
    pub pubkey: [u8; 32],
    pub bond_lem: u64,
    pub registration_height: u64,
    pub bootstrap: bool,
}

/// Immutable validator set snapshot for an epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorSnapshot {
    pub epoch: u32,
    pub members: Vec<ValidatorMember>,
    pub validator_set_root: [u8; 32],
}

impl ValidatorSnapshot {
    /// Canonical validator-set root:
    /// `BLAKE3("LEC-v1-validator-set" || epoch || count || members...)` where each member
    /// contributes `index || pubkey || bond || registration_height || bootstrap_flag`.
    pub fn compute_root(epoch: u32, members: &[ValidatorMember]) -> [u8; 32] {
        let mut parts: Vec<Vec<u8>> = Vec::with_capacity(members.len() + 2);
        parts.push(epoch.to_le_bytes().to_vec());
        parts.push((members.len() as u16).to_le_bytes().to_vec());
        for m in members {
            let mut b = Vec::with_capacity(1 + 32 + 8 + 8 + 1);
            b.push(m.index);
            b.extend_from_slice(&m.pubkey);
            b.extend_from_slice(&m.bond_lem.to_le_bytes());
            b.extend_from_slice(&m.registration_height.to_le_bytes());
            b.push(m.bootstrap as u8);
            parts.push(b);
        }
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
        hash::domain_hash(D_VALIDATOR_SET, &refs)
    }

    /// Build a genesis bootstrap snapshot: exactly the 7 genesis bootstrap keys, equal
    /// weight, sorted by pubkey for deterministic indices, flagged `bootstrap = true`.
    pub fn bootstrap(epoch: u32, genesis_keys: &[[u8; 32]]) -> Result<Self, FinalityError> {
        if genesis_keys.len() != BOOTSTRAP_VALIDATOR_COUNT {
            return Err(FinalityError::ValidatorSet(
                "bootstrap snapshot requires exactly 7 keys",
            ));
        }
        let mut keys = genesis_keys.to_vec();
        keys.sort_unstable();
        let members: Vec<ValidatorMember> = keys
            .into_iter()
            .enumerate()
            .map(|(i, pubkey)| ValidatorMember {
                index: i as u8,
                pubkey,
                bond_lem: 0,
                registration_height: 0,
                bootstrap: true,
            })
            .collect();
        let root = Self::compute_root(epoch, &members);
        Ok(ValidatorSnapshot {
            epoch,
            members,
            validator_set_root: root,
        })
    }

    /// Select the top 64 bonded active validators (`bond >= B_val`, non-tombstone,
    /// `activation_epoch <= epoch`) ordered by `(bond desc, registration_height asc,
    /// pubkey asc)`. More bond does not add vote weight; it only ranks admission.
    pub fn from_candidates(
        epoch: u32,
        candidates: &[ValidatorCandidate],
    ) -> Result<Self, FinalityError> {
        let mut eligible: Vec<&ValidatorCandidate> = candidates
            .iter()
            .filter(|c| {
                !c.tombstone
                    && c.bond_lem >= B_VAL_LEM
                    && c.activation_epoch <= epoch
                    && !c.pubkey.iter().all(|&b| b == 0)
            })
            .collect();
        eligible.sort_by(|a, b| {
            b.bond_lem
                .cmp(&a.bond_lem)
                .then_with(|| a.registration_height.cmp(&b.registration_height))
                .then_with(|| a.pubkey.cmp(&b.pubkey))
        });
        eligible.truncate(VALIDATOR_COMMITTEE_M);
        let members: Vec<ValidatorMember> = eligible
            .into_iter()
            .enumerate()
            .map(|(i, c)| ValidatorMember {
                index: i as u8,
                pubkey: c.pubkey,
                bond_lem: c.bond_lem,
                registration_height: c.registration_height,
                bootstrap: false,
            })
            .collect();
        let root = Self::compute_root(epoch, &members);
        Ok(ValidatorSnapshot {
            epoch,
            members,
            validator_set_root: root,
        })
    }

    /// Number of members in the snapshot.
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// True when there are no members.
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// True when this snapshot is a bootstrap snapshot.
    pub fn is_bootstrap(&self) -> bool {
        !self.members.is_empty() && self.members.iter().all(|m| m.bootstrap)
    }

    /// Member by index.
    pub fn member(&self, index: u8) -> Option<&ValidatorMember> {
        self.members.get(index as usize)
    }

    /// Effective quorum for this snapshot under `policy`.
    pub fn quorum(&self, policy: &BootstrapPolicy) -> u32 {
        if self.is_bootstrap() || policy.is_bootstrap_epoch(self.epoch) {
            crate::bootstrap::BOOTSTRAP_QUORUM
        } else {
            (2 * self.members.len() as u32) / 3 + 1
        }
    }

    /// Reject a snapshot whose membership violates the bootstrap / post-handoff rule:
    /// * bootstrap snapshots must only contain genesis bootstrap keys;
    /// * post-handoff snapshots must not contain any bootstrap-flagged member (and
    ///   bootstrap keys are rejected as bootstrap authorities).
    pub fn validate_against_policy(&self, policy: &BootstrapPolicy) -> Result<(), FinalityError> {
        let bootstrap_epoch = policy.is_bootstrap_epoch(self.epoch);
        for m in &self.members {
            if m.bootstrap {
                if !bootstrap_epoch {
                    return Err(FinalityError::BootstrapKeyRejected);
                }
                if !policy.bootstrap_vote_authorized(&m.pubkey, self.epoch) {
                    return Err(FinalityError::BootstrapKeyRejected);
                }
            } else if bootstrap_epoch {
                return Err(FinalityError::WrongSnapshotType(
                    "non-bootstrap member in bootstrap epoch",
                ));
            }
            if m.index as usize >= self.members.len() {
                return Err(FinalityError::ValidatorSet("bad member index"));
            }
        }
        if self.validator_set_root != Self::compute_root(self.epoch, &self.members) {
            return Err(FinalityError::ValidatorSet("snapshot root mismatch"));
        }
        if self.members.len() > VALIDATOR_COMMITTEE_M {
            return Err(FinalityError::ValidatorSet("more than 64 validators"));
        }
        Ok(())
    }
}

/// Validator signing key (RedPallas secret on Pallas). `Debug` redacts the secret.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ValidatorSigner {
    ask: Fq,
    pub pubkey: [u8; 32],
}

impl fmt::Debug for ValidatorSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatorSigner")
            .field("asks", &"<redacted>")
            .field("pubkey", &hex::encode(self.pubkey))
            .finish()
    }
}

impl ValidatorSigner {
    /// Derive a deterministic validator keypair from a 32-byte seed
    /// (`ask = wide_reduce(BLAKE3("LEC-v1-validator-key" || seed) 64 B)`).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut h = blake3::Hasher::new();
        h.update(b"LEC-v1-validator-key");
        h.update(seed);
        let mut xof = h.finalize_xof();
        let mut wide = [0u8; 64];
        xof.fill(&mut wide);
        let ask = fq_from_uniform_bytes(&wide);
        let pubkey = point_to_bytes(&scalar_mul_base(ask));
        ValidatorSigner { ask, pubkey }
    }

    /// Redacted scalar bytes helper (kept private; never logged).
    #[allow(dead_code)]
    pub(crate) fn secret_bytes(&self) -> [u8; 32] {
        fq_to_repr(self.ask)
    }

    /// Sign a finality message digest with RedPallas.
    pub fn sign_message(&self, msg: &[u8]) -> [u8; 64] {
        redpallas::sign(self.ask, msg)
    }

    /// Verify a signature under this signer's public key.
    pub fn verify_message(&self, msg: &[u8], sig: &[u8; 64]) -> bool {
        redpallas::verify(&self.pubkey, msg, sig).is_ok()
    }
}
