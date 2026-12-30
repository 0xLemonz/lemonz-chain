//! Tokenomics: block subsidy schedule, reward split, slash split (Blueprint §5.5, Round 3 lock).
//!
//! Round 3 LOCKED: tail emission (`0.25 LEC/block`) starts naturally at Halving 5
//! (`height = 10,500,000`). Cumulative issuance at that height is exactly
//! **20,343,750 LEC** and there is **no** `TAIL_TRANSITION_LOCKBOX_CREDIT` jump.

use crate::constants::*;

/// Number of halving eras before tail emission begins (eras 0..=4).
pub const ERAS_BEFORE_TAIL: u64 = 5;

/// Era index for a block height. `0..=4` are halving eras; `>= 5` is tail emission.
pub const fn era_for_height(height: u64) -> u64 {
    height / HALVING_INTERVAL_BLOCKS
}

/// Block subsidy (issuance) for a block at `height`, in `lem`.
///
/// * Eras 0..=4: `5.0 / 2^era` LEC = `500,000,000 >> era` lem.
/// * Tail (era >= 5): `25,000,000` lem (0.25 LEC) — no further halving.
pub const fn block_subsidy_lem(height: u64) -> u64 {
    let era = era_for_height(height);
    if era < ERAS_BEFORE_TAIL {
        INITIAL_BLOCK_REWARD_LEM >> era
    } else {
        TAIL_EMISSION_LEM
    }
}

/// Cumulative issuance for all blocks in `[0, height)` in `lem` (u128, no overflow).
///
/// Closed form; equals the sum of `block_subsidy_lem(h)` for `h in 0..height`.
pub const fn cumulative_issuance_lem(height: u64) -> u128 {
    let full_eras = if height / HALVING_INTERVAL_BLOCKS < ERAS_BEFORE_TAIL {
        height / HALVING_INTERVAL_BLOCKS
    } else {
        ERAS_BEFORE_TAIL
    };
    let mut issued: u128 = 0;
    let mut era: u64 = 0;
    while era < full_eras {
        issued += (HALVING_INTERVAL_BLOCKS as u128) * ((INITIAL_BLOCK_REWARD_LEM >> era) as u128);
        era += 1;
    }
    let covered = full_eras * HALVING_INTERVAL_BLOCKS;
    let remaining = height - covered;
    if full_eras == ERAS_BEFORE_TAIL {
        // Tail emission for every remaining block.
        issued += (remaining as u128) * (TAIL_EMISSION_LEM as u128);
    } else {
        // Partial block range inside the current halving era.
        issued += (remaining as u128) * ((INITIAL_BLOCK_REWARD_LEM >> full_eras) as u128);
    }
    issued
}

/// Result of splitting an amount by the 70/20/10 bps reward split.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RewardSplit {
    pub miner_lem: u64,
    pub validators_lem: u64,
    pub lockbox_lem: u64,
}

impl RewardSplit {
    pub const fn total(&self) -> u128 {
        (self.miner_lem as u128) + (self.validators_lem as u128) + (self.lockbox_lem as u128)
    }
}

/// Split an amount (subsidy or fee) 70% miner / 20% validators / 10% lockbox.
///
/// `miner = floor(amount * 7000 / 10000)`, `validators = floor(amount * 2000 / 10000)`,
/// `lockbox = amount - miner - validators`. The sum is *always* exactly `amount`.
pub const fn split_reward(amount_lem: u64) -> RewardSplit {
    let a = amount_lem as u128;
    let miner = ((a * REWARD_SPLIT_BPS[0] as u128) / REWARD_SPLIT_TOTAL_BPS as u128) as u64;
    let validators = ((a * REWARD_SPLIT_BPS[1] as u128) / REWARD_SPLIT_TOTAL_BPS as u128) as u64;
    let lockbox = amount_lem - miner - validators;
    RewardSplit {
        miner_lem: miner,
        validators_lem: validators,
        lockbox_lem: lockbox,
    }
}

/// Split a slashed bond: 50% to the reporter (`tu`), 50% to the Lockbox.
/// The remainder (for odd values) goes to the Lockbox so the sum is exact.
pub const fn slash_split(bond_lem: u64) -> (u64, u64) {
    let reporter = ((bond_lem as u128 * SLASH_REPORTER_BPS as u128) / 10_000) as u64;
    let lockbox = bond_lem - reporter;
    (reporter, lockbox)
}

/// `TAIL_TRANSITION_LOCKBOX_CREDIT_LEM` as a runtime fn (Round 3 lock: always 0).
pub const fn tail_transition_lockbox_credit_lem() -> u64 {
    TAIL_TRANSITION_LOCKBOX_CREDIT_LEM
}

/// Total supply cap of the halving series (without tail) in `lem`: 21,000,000 LEC.
pub const INITIAL_HALVING_SUPPLY_LEM: u128 =
    (INITIAL_HALVING_SUPPLY_LEC as u128) * (LEM_PER_LEC as u128);
