//! Slashing evidence (`DoubleVote` / `SurroundVote`) and `SlashTx` construction
//! (Blueprint §5.3, 50% reporter `tu` + 50% Lockbox, no silent burn).

use crate::bootstrap::BootstrapPolicy;
use crate::finality::{FinalityError, FinalityVote, VotePhase};
use crate::validator::ValidatorSnapshot;
use lec_primitives::constants::{B_VAL_LEM, SLASH_LOCKBOX_BPS, SLASH_REPORTER_BPS};
use lec_primitives::tokenomics::slash_split;

/// Equivocation evidence kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EquivocationKind {
    /// Two Precommits in the same epoch and round for different checkpoint hashes.
    DoubleVote,
    /// Two Precommits in different rounds of the same epoch for different checkpoint
    /// hashes (conflicting locks).
    SurroundVote,
}

/// Evidence submitted for slashing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlashEvidence {
    DoubleVote {
        first: FinalityVote,
        second: FinalityVote,
    },
    SurroundVote {
        inner: FinalityVote,
        outer: FinalityVote,
    },
}

/// Resulting slash transaction (bonds are transparent `tu` balances in the Turnstile).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlashTx {
    pub validator_pubkey: [u8; 32],
    pub reporter_account: [u8; 20],
    pub bond_lem: u64,
    pub reporter_share_lem: u64,
    pub lockbox_share_lem: u64,
    pub kind: EquivocationKind,
}

impl SlashTx {
    /// Verify the 50/50 split invariant and exact bond amount.
    pub fn verify(&self) -> Result<(), FinalityError> {
        if self.bond_lem != B_VAL_LEM {
            return Err(FinalityError::InvalidEvidence(
                "slash bond != B_val (2,500 LEC)",
            ));
        }
        let (reporter, lockbox) = slash_split(self.bond_lem);
        if self.reporter_share_lem != reporter || self.lockbox_share_lem != lockbox {
            return Err(FinalityError::InvalidEvidence(
                "slash split != 50% reporter / 50% lockbox",
            ));
        }
        if self.reporter_share_lem + self.lockbox_share_lem != self.bond_lem {
            return Err(FinalityError::InvalidEvidence(
                "slash shares do not sum to bond",
            ));
        }
        Ok(())
    }

    /// Verify the split invariant using raw bps constants too.
    pub fn bps_are_exact_50_50() -> bool {
        SLASH_REPORTER_BPS == 5000 && SLASH_LOCKBOX_BPS == 5000
    }
}

/// Verify equivocation evidence and build the exact `SlashTx` paying 50% to the reporter
/// account (`tu`) and 50% to the Lockbox.
pub fn verify_equivocation(
    evidence: &SlashEvidence,
    snapshot: &ValidatorSnapshot,
    policy: &BootstrapPolicy,
    reporter_account: [u8; 20],
) -> Result<SlashTx, FinalityError> {
    let (first, second, kind) = match evidence {
        SlashEvidence::DoubleVote { first, second } => {
            (first, second, EquivocationKind::DoubleVote)
        }
        SlashEvidence::SurroundVote { inner, outer } => {
            (inner, outer, EquivocationKind::SurroundVote)
        }
    };
    if first.phase != VotePhase::Precommit || second.phase != VotePhase::Precommit {
        return Err(FinalityError::InvalidEvidence(
            "slashing requires two Precommit votes",
        ));
    }
    if first.validator_index != second.validator_index {
        return Err(FinalityError::InvalidEvidence(
            "votes are from different validators",
        ));
    }
    if first.epoch != second.epoch {
        return Err(FinalityError::InvalidEvidence(
            "votes are from different epochs",
        ));
    }
    if first.network_id != second.network_id {
        return Err(FinalityError::InvalidEvidence(
            "votes are from different networks",
        ));
    }
    if first.checkpoint_hash == second.checkpoint_hash {
        return Err(FinalityError::InvalidEvidence(
            "votes are for the same checkpoint",
        ));
    }
    match kind {
        EquivocationKind::DoubleVote => {
            if first.round != second.round {
                return Err(FinalityError::InvalidEvidence(
                    "DoubleVote requires the same round",
                ));
            }
        }
        EquivocationKind::SurroundVote => {
            // F-7: a SurroundVote is only slashable when nested with at least one
            // intermediate round (inner.round < X.round < outer.round) and with the
            // inner/outer fields in that order. Two honest precommits in consecutive
            // rounds (e.g. round r then round r+1 after a legitimate unlock/advance) are
            // NOT slashable. Until explicit Polka/lock evidence is encoded in votes, this
            // is the conservative opt-in rule (avoids false-slashing an honest validator).
            if first.round >= second.round {
                return Err(FinalityError::InvalidEvidence(
                    "SurroundVote requires inner.round < outer.round and nested rounds",
                ));
            }
            if second.round < first.round.saturating_add(2) {
                return Err(FinalityError::InvalidEvidence(
                    "SurroundVote requires a nested intermediate round (consecutive rounds are not slashable)",
                ));
            }
        }
    }
    first.verify(snapshot, policy)?;
    second.verify(snapshot, policy)?;
    let member = snapshot
        .member(first.validator_index)
        .ok_or(FinalityError::InvalidEvidence("validator index missing"))?;
    let (reporter_share_lem, lockbox_share_lem) = slash_split(B_VAL_LEM);
    let tx = SlashTx {
        validator_pubkey: member.pubkey,
        reporter_account,
        bond_lem: B_VAL_LEM,
        reporter_share_lem,
        lockbox_share_lem,
        kind,
    };
    tx.verify()?;
    Ok(tx)
}
