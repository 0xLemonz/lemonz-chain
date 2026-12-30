//! Turnstile accounting (Blueprint §4.5, D-08).
//!
//! Three transparent buckets: `transparent_supply`, `shielded_pool_supply`,
//! `lockbox_supply`, plus `total_supply`, `cumulative_issuance`, `cumulative_fees`.
//! v1 has **no burn**: `total_supply == cumulative_issuance` at every block checkpoint.

use crate::constants::*;
use crate::hash;
use crate::tokenomics::{slash_split, split_reward, tail_transition_lockbox_credit_lem};
use core::fmt;

/// Turnstile invariant / accounting error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TurnstileError {
    /// Supply conservation violated (`E-0610`).
    Conservation {
        inputs: u128,
        outputs: u128,
        fee: u128,
    },
    /// `total_supply != transparent + shielded + lockbox`.
    SupplySumMismatch,
    /// `total_supply != cumulative_issuance` (no burn in v1).
    IssuanceMismatch { total: u128, issued: u128 },
    /// Pool underflow (e.g. unshield larger than shielded pool).
    PoolUnderflow(&'static str),
    /// Arithmetic overflow.
    Overflow,
    /// Slash mutation violates the 50/50 lockbox rule.
    SlashInvariant,
}

impl fmt::Display for TurnstileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TurnstileError::Conservation {
                inputs,
                outputs,
                fee,
            } => write!(
                f,
                "E-0610: value conservation violated: inputs {inputs} != outputs {outputs} + fee {fee}"
            ),
            TurnstileError::SupplySumMismatch => {
                write!(f, "turnstile: total_supply != transparent + shielded + lockbox")
            }
            TurnstileError::IssuanceMismatch { total, issued } => {
                write!(f, "turnstile: total_supply {total} != cumulative_issuance {issued}")
            }
            TurnstileError::PoolUnderflow(pool) => write!(f, "turnstile: pool underflow: {pool}"),
            TurnstileError::Overflow => write!(f, "turnstile: arithmetic overflow"),
            TurnstileError::SlashInvariant => write!(f, "turnstile: slash split invariant failed"),
        }
    }
}

impl std::error::Error for TurnstileError {}

impl TurnstileError {
    /// Consensus error code.
    pub const fn code(&self) -> &'static str {
        match self {
            TurnstileError::Conservation { .. } => "E-0610",
            _ => "E-0611",
        }
    }
}

/// Value movement of one transaction as seen by the Turnstile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct TxValueDelta {
    pub transparent_in: u128,
    pub transparent_out: u128,
    pub shielded_in: u128,
    pub shielded_out: u128,
    pub fee_lem: u64,
}

/// Turnstile state carried in `ChainState` and committed in every checkpoint root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TurnstileState {
    pub transparent_supply: u128,
    pub shielded_pool_supply: u128,
    pub lockbox_supply: u128,
    pub total_supply: u128,
    pub cumulative_issuance: u128,
    pub cumulative_fees: u128,
    pub epoch_enc_key_commitment: [u8; 32],
    pub prev_turnstile_root: [u8; 32],
    pub turnstile_root: [u8; 32],
    pub height: u64,
    pub epoch: u32,
}

impl TurnstileState {
    /// Genesis state: zero supply, zero issuance, no premine.
    pub fn genesis(epoch_enc_key_commitment: [u8; 32]) -> Self {
        let mut s = Self {
            transparent_supply: 0,
            shielded_pool_supply: 0,
            lockbox_supply: 0,
            total_supply: 0,
            cumulative_issuance: 0,
            cumulative_fees: 0,
            epoch_enc_key_commitment,
            prev_turnstile_root: [0u8; 32],
            turnstile_root: [0u8; 32],
            height: 0,
            epoch: 0,
        };
        s.turnstile_root = s.compute_root();
        s
    }

    /// Canonical Turnstile root:
    /// `BLAKE3(D_TURNSTILE || epoch || height || transparent || shielded || lockbox ||
    ///          cumulative_issuance || cumulative_fees || epoch_enc_key_commitment ||
    ///          prev_turnstile_root)`.
    pub fn compute_root(&self) -> [u8; 32] {
        let epoch = self.epoch.to_le_bytes();
        let height = self.height.to_le_bytes();
        let transparent = self.transparent_supply.to_le_bytes();
        let shielded = self.shielded_pool_supply.to_le_bytes();
        let lockbox = self.lockbox_supply.to_le_bytes();
        let issued = self.cumulative_issuance.to_le_bytes();
        let fees = self.cumulative_fees.to_le_bytes();
        hash::domain_hash(
            hash::D_TURNSTILE,
            &[
                &epoch,
                &height,
                &transparent,
                &shielded,
                &lockbox,
                &issued,
                &fees,
                &self.epoch_enc_key_commitment,
                &self.prev_turnstile_root,
            ],
        )
    }

    /// Re-seal the root after mutations (previous root is chained into the new one).
    pub fn seal(&mut self) {
        self.turnstile_root = self.compute_root();
    }

    /// Apply one transaction's value movement.
    ///
    /// * Conservation: `transparent_in + shielded_in == transparent_out + shielded_out + fee`.
    /// * Fees are split 70/20/10: miner share and validator share stay transparent, the
    ///   lockbox share moves to `lockbox_supply` (no burn, v1).
    pub fn apply_tx(&mut self, d: &TxValueDelta) -> Result<(), TurnstileError> {
        let inputs = d
            .transparent_in
            .checked_add(d.shielded_in)
            .ok_or(TurnstileError::Overflow)?;
        let outputs = d
            .transparent_out
            .checked_add(d.shielded_out)
            .and_then(|v| v.checked_add(d.fee_lem as u128))
            .ok_or(TurnstileError::Overflow)?;
        if inputs != outputs {
            return Err(TurnstileError::Conservation {
                inputs,
                outputs: d.transparent_out + d.shielded_out,
                fee: d.fee_lem as u128,
            });
        }

        // Transparent pool: spent inputs leave, newly created outputs enter.
        self.transparent_supply = self
            .transparent_supply
            .checked_sub(d.transparent_in)
            .and_then(|v| v.checked_add(d.transparent_out))
            .ok_or(TurnstileError::PoolUnderflow("transparent"))?;
        // Shielded pool: spent notes leave, newly created output notes enter.
        self.shielded_pool_supply = self
            .shielded_pool_supply
            .checked_sub(d.shielded_in)
            .and_then(|v| v.checked_add(d.shielded_out))
            .ok_or(TurnstileError::PoolUnderflow("shielded"))?;
        // Fee split 70/20/10.
        let split = split_reward(d.fee_lem);
        self.transparent_supply = self
            .transparent_supply
            .checked_add(split.miner_lem as u128)
            .and_then(|v| v.checked_add(split.validators_lem as u128))
            .ok_or(TurnstileError::Overflow)?;
        self.lockbox_supply = self
            .lockbox_supply
            .checked_add(split.lockbox_lem as u128)
            .ok_or(TurnstileError::Overflow)?;
        self.cumulative_fees = self
            .cumulative_fees
            .checked_add(d.fee_lem as u128)
            .ok_or(TurnstileError::Overflow)?;
        self.invariant()?;
        self.seal();
        Ok(())
    }

    /// Settle the block subsidy (subsidy + 70/20/10 split + cumulative issuance).
    ///
    /// At `FIFTH_HALVING_HEIGHT` there is **no** lockbox jump (Round 3 lock); the
    /// subsidy simply becomes `0.25 LEC` from that height on. Returns the subsidy.
    pub fn settle_block(&mut self, height: u64) -> Result<u64, TurnstileError> {
        self.settle_block_with_bft_lockbox(height, false)
    }

    /// Settle the block subsidy with an explicit destination for the 20% BFT share.
    ///
    /// * `bft_to_lockbox == false`: normal 70/20/10 split (miner 70% transparent,
    ///   validators 20% transparent, lockbox 10%).
    /// * `bft_to_lockbox == true` (genesis bootstrap epochs, Steering #298): the 20%
    ///   validator share is routed to the Lockbox — zero personal validator reward.
    ///   Miner still receives 70%; Lockbox receives 30%. Total supply and issuance are
    ///   unchanged.
    pub fn settle_block_with_bft_lockbox(
        &mut self,
        height: u64,
        bft_to_lockbox: bool,
    ) -> Result<u64, TurnstileError> {
        use crate::tokenomics::block_subsidy_lem;
        let subsidy = block_subsidy_lem(height);
        let split = split_reward(subsidy);
        let validators_to_transparent = if bft_to_lockbox {
            0u64
        } else {
            split.validators_lem
        };
        let validators_to_lockbox = if bft_to_lockbox {
            split.validators_lem
        } else {
            0u64
        };
        self.transparent_supply = self
            .transparent_supply
            .checked_add(split.miner_lem as u128)
            .and_then(|v| v.checked_add(validators_to_transparent as u128))
            .ok_or(TurnstileError::Overflow)?;
        self.lockbox_supply = self
            .lockbox_supply
            .checked_add(split.lockbox_lem as u128)
            .and_then(|v| v.checked_add(validators_to_lockbox as u128))
            .ok_or(TurnstileError::Overflow)?;
        // Round 3 lock: `tail_transition_lockbox_credit_lem() == 0`, kept explicit.
        let credit = tail_transition_lockbox_credit_lem() as u128;
        if credit != 0 {
            self.lockbox_supply = self
                .lockbox_supply
                .checked_add(credit)
                .ok_or(TurnstileError::Overflow)?;
        }
        self.cumulative_issuance = self
            .cumulative_issuance
            .checked_add(subsidy as u128)
            .and_then(|v| v.checked_add(credit))
            .ok_or(TurnstileError::Overflow)?;
        self.total_supply = self
            .total_supply
            .checked_add(subsidy as u128)
            .and_then(|v| v.checked_add(credit))
            .ok_or(TurnstileError::Overflow)?;
        self.height = height;
        self.epoch = (height / EPOCH_BLOCKS) as u32;
        self.invariant()?;
        self.seal();
        Ok(subsidy)
    }

    /// Apply a `SlashTx`: full bond `B_val` moves from the validator's transparent balance
    /// to **50% reporter `tu` + 50% Lockbox**. Total supply is preserved.
    pub fn apply_slash(&mut self, bond_lem: u64) -> Result<(), TurnstileError> {
        if bond_lem != B_VAL_LEM {
            return Err(TurnstileError::SlashInvariant);
        }
        let (reporter, lockbox) = slash_split(bond_lem);
        // Validator's bond leaves transparent; reporter share returns to transparent.
        self.transparent_supply = self
            .transparent_supply
            .checked_sub(bond_lem as u128)
            .and_then(|v| v.checked_add(reporter as u128))
            .ok_or(TurnstileError::PoolUnderflow("transparent"))?;
        self.lockbox_supply = self
            .lockbox_supply
            .checked_add(lockbox as u128)
            .ok_or(TurnstileError::Overflow)?;
        self.invariant()?;
        self.seal();
        Ok(())
    }

    /// Apply a Lockbox spend (transparent destination): only allowed when the caller has
    /// verified the `>= quorum` vote and the `720` epoch timelock. Moves `amount` from
    /// lockbox to transparent.
    pub fn apply_lockbox_spend(&mut self, amount_lem: u64) -> Result<(), TurnstileError> {
        self.lockbox_supply = self
            .lockbox_supply
            .checked_sub(amount_lem as u128)
            .ok_or(TurnstileError::PoolUnderflow("lockbox"))?;
        self.transparent_supply = self
            .transparent_supply
            .checked_add(amount_lem as u128)
            .ok_or(TurnstileError::Overflow)?;
        self.invariant()?;
        self.seal();
        Ok(())
    }

    /// Canonical snapshot bytes for persistent storage (TurnstileState section).
    pub fn snapshot_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 6 * 16 + 32 * 3 + 8 + 4);
        out.extend_from_slice(b"LECTRN1\0");
        for v in [
            self.transparent_supply,
            self.shielded_pool_supply,
            self.lockbox_supply,
            self.total_supply,
            self.cumulative_issuance,
            self.cumulative_fees,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&self.epoch_enc_key_commitment);
        out.extend_from_slice(&self.prev_turnstile_root);
        out.extend_from_slice(&self.turnstile_root);
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out
    }

    /// Decode a `snapshot_bytes` TurnstileState section.
    pub fn from_snapshot_bytes(bytes: &[u8]) -> Result<Self, TurnstileError> {
        if bytes.len() != 8 + 6 * 16 + 32 * 3 + 8 + 4 || &bytes[..8] != b"LECTRN1\0" {
            return Err(TurnstileError::Overflow);
        }
        let mut p = 8usize;
        let take16 = |p: &mut usize| -> u128 {
            let v = u128::from_le_bytes(bytes[*p..*p + 16].try_into().unwrap());
            *p += 16;
            v
        };
        let transparent_supply = take16(&mut p);
        let shielded_pool_supply = take16(&mut p);
        let lockbox_supply = take16(&mut p);
        let total_supply = take16(&mut p);
        let cumulative_issuance = take16(&mut p);
        let cumulative_fees = take16(&mut p);
        let mut epoch_enc_key_commitment = [0u8; 32];
        epoch_enc_key_commitment.copy_from_slice(&bytes[p..p + 32]);
        p += 32;
        let mut prev_turnstile_root = [0u8; 32];
        prev_turnstile_root.copy_from_slice(&bytes[p..p + 32]);
        p += 32;
        let mut turnstile_root = [0u8; 32];
        turnstile_root.copy_from_slice(&bytes[p..p + 32]);
        p += 32;
        let height = u64::from_le_bytes(bytes[p..p + 8].try_into().unwrap());
        p += 8;
        let epoch = u32::from_le_bytes(bytes[p..p + 4].try_into().unwrap());
        let _ = p;
        let state = TurnstileState {
            transparent_supply,
            shielded_pool_supply,
            lockbox_supply,
            total_supply,
            cumulative_issuance,
            cumulative_fees,
            epoch_enc_key_commitment,
            prev_turnstile_root,
            turnstile_root,
            height,
            epoch,
        };
        if state.turnstile_root != state.compute_root() {
            return Err(TurnstileError::SlashInvariant);
        }
        Ok(state)
    }

    /// Check the Turnstile invariants.
    pub fn invariant(&self) -> Result<(), TurnstileError> {
        let sum = self
            .transparent_supply
            .checked_add(self.shielded_pool_supply)
            .and_then(|v| v.checked_add(self.lockbox_supply))
            .ok_or(TurnstileError::Overflow)?;
        if sum != self.total_supply {
            return Err(TurnstileError::SupplySumMismatch);
        }
        if self.total_supply != self.cumulative_issuance {
            return Err(TurnstileError::IssuanceMismatch {
                total: self.total_supply,
                issued: self.cumulative_issuance,
            });
        }
        Ok(())
    }
}
