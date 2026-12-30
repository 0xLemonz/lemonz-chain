//! Sticky fork choice (Blueprint §5.1 + Steering #298).
//!
//! The PoW chain may only reorg among descendants of the latest finalized checkpoint.
//! A heavier PoW chain that conflicts with the latest `Finality QC` is deterministically
//! rejected regardless of its accumulated chainwork. Among valid descendants, the chain
//! with the greatest `chainwork` wins; ties are broken by the lexicographically smaller
//! block hash.

use crate::finality::FinalityCheckpoint;

/// A chain head's fork-choice summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainHead {
    pub hash: [u8; 32],
    pub height: u64,
    /// `sum floor(2^256 / target)`, saturated to u128.
    pub chainwork: u128,
    /// True iff this chain descends from the latest finalized checkpoint (or, when there
    /// is no finality certificate yet, from genesis). The node computes this from its
    /// header ancestry index; callers must not simply set it to true when an ancestor at
    /// the finalized height has a different hash.
    pub extends_finalized: bool,
}

/// Deterministic rejection reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StickyRejection {
    /// Candidate chain conflicts with the latest finality QC.
    ConflictsWithFinality,
}

/// Fork-choice decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForkChoice {
    KeepCurrent,
    PreferCandidate,
    RejectCandidate(StickyRejection),
}

/// Sticky fork choice:
/// 1. if a finalized checkpoint exists and the candidate does not extend it, reject the
///    candidate deterministically, even when its PoW chainwork is heavier;
/// 2. otherwise choose the greater chainwork;
/// 3. exact chainwork tie -> smaller block hash lexicographically.
pub fn sticky_fork_choice(
    current: &ChainHead,
    candidate: &ChainHead,
    finalized: Option<&FinalityCheckpoint>,
) -> ForkChoice {
    if finalized.is_some() {
        if !candidate.extends_finalized {
            return ForkChoice::RejectCandidate(StickyRejection::ConflictsWithFinality);
        }
        if !current.extends_finalized {
            // The candidate is on the finalized branch and the current head is not:
            // the finalized branch must win regardless of chainwork.
            return ForkChoice::PreferCandidate;
        }
    }
    if candidate.chainwork > current.chainwork {
        ForkChoice::PreferCandidate
    } else if candidate.chainwork < current.chainwork {
        ForkChoice::KeepCurrent
    } else if candidate.hash < current.hash {
        ForkChoice::PreferCandidate
    } else {
        ForkChoice::KeepCurrent
    }
}

/// Helper to validate that a candidate chain's ancestor at the finalized height matches
/// the finalized checkpoint hash. `ancestor_hash_at_finalized_height` is the hash of the
/// candidate's block at `finalized.height` (or `None` if the candidate is shorter).
pub fn extends_finalized_checkpoint(
    finalized: Option<&FinalityCheckpoint>,
    ancestor_hash_at_finalized_height: Option<[u8; 32]>,
) -> bool {
    match finalized {
        None => true,
        Some(fin) => ancestor_hash_at_finalized_height == Some(fin.hash),
    }
}
