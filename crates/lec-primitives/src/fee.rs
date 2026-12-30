//! ZIP-317 quantized fee schedule (Blueprint §5.5.2, D-10).

use crate::constants::*;
use core::fmt;

/// Fee rule error (`E-0603`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeeError {
    /// `fee_lem != required_fee_lem(logical_actions)`.
    FeeMismatch { expected: u64, got: u64 },
    /// Fee grid step out of range.
    StepOutOfRange(u8),
    /// Arithmetic overflow.
    Overflow,
}

impl FeeError {
    pub const fn code(&self) -> &'static str {
        match self {
            FeeError::FeeMismatch { .. } => "E-0603",
            FeeError::StepOutOfRange(_) | FeeError::Overflow => "E-0603",
        }
    }
}

impl fmt::Display for FeeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FeeError::FeeMismatch { expected, got } => {
                write!(f, "E-0603: fee mismatch: expected {expected}, got {got}")
            }
            FeeError::StepOutOfRange(s) => write!(f, "E-0603: fee step out of range: {s}"),
            FeeError::Overflow => write!(f, "E-0603: fee arithmetic overflow"),
        }
    }
}

impl std::error::Error for FeeError {}

/// Logical action count:
/// `action_slots + ceil(transparent_inputs / 2) + ceil(transparent_outputs / 2)`.
pub const fn logical_actions(
    action_slots: u32,
    transparent_inputs: u32,
    transparent_outputs: u32,
) -> u32 {
    action_slots + transparent_inputs.div_ceil(2) + transparent_outputs.div_ceil(2)
}

/// Required fee in `lem`:
/// `marginal_fee * (max(GRACE, logical) + 2 * max(0, logical - GRACE))`.
pub fn required_fee_lem(marginal_fee_lem: u64, logical: u32) -> Result<u64, FeeError> {
    let la = logical as u128;
    let grace = GRACE_ACTIONS as u128;
    let charged = core::cmp::max(grace, la) + 2 * la.saturating_sub(grace);
    let fee = (marginal_fee_lem as u128)
        .checked_mul(charged)
        .ok_or(FeeError::Overflow)?;
    u64::try_from(fee).map_err(|_| FeeError::Overflow)
}

/// Marginal fee on the ZIP-317 grid `10,000 × 2^step` (clamped to `FEE_MAX_STEP`).
pub const fn marginal_fee_for_step(step: u8) -> Result<u64, FeeError> {
    if step > FEE_MAX_STEP {
        return Err(FeeError::StepOutOfRange(step));
    }
    let fee = FEE_GRID_BASE_LEM << step;
    if fee < FEE_MIN_LEM || fee > FEE_MAX_LEM {
        return Err(FeeError::StepOutOfRange(step));
    }
    Ok(fee)
}

/// Fee schedule state for the current fee interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeSchedule {
    step: u8,
    blocks_in_interval: u64,
    action_utilization_bps_sum: u128,
}

impl Default for FeeSchedule {
    fn default() -> Self {
        Self::initial()
    }
}

impl FeeSchedule {
    /// Initial schedule: step 4 → 160,000 lem per logical action.
    pub const fn initial() -> Self {
        Self {
            step: MARGINAL_FEE_INITIAL_STEP,
            blocks_in_interval: 0,
            action_utilization_bps_sum: 0,
        }
    }

    pub const fn step(&self) -> u8 {
        self.step
    }

    /// Current marginal fee in `lem`.
    pub const fn marginal_fee_lem(&self) -> u64 {
        FEE_GRID_BASE_LEM << self.step
    }

    /// Blocks accumulated in the current fee-adjust interval.
    pub const fn blocks_in_interval(&self) -> u64 {
        self.blocks_in_interval
    }

    /// Required fee for a transaction with `logical` logical actions under this schedule.
    pub fn required_fee(&self, logical: u32) -> Result<u64, FeeError> {
        required_fee_lem(self.marginal_fee_lem(), logical)
    }

    /// Enforce the exact-fee rule: `fee_lem` must equal the required fee (`E-0603`).
    /// No custom fee and no priority fee exist in v1.
    pub fn check_exact_fee(&self, fee_lem: u64, logical: u32) -> Result<(), FeeError> {
        let expected = self.required_fee(logical)?;
        if fee_lem != expected {
            return Err(FeeError::FeeMismatch {
                expected,
                got: fee_lem,
            });
        }
        Ok(())
    }

    /// Snapshot bytes for persistent storage (FeeSchedule section).
    pub fn snapshot_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 1 + 8 + 16);
        out.extend_from_slice(b"LECFEE1\0");
        out.push(self.step);
        out.extend_from_slice(&self.blocks_in_interval.to_le_bytes());
        out.extend_from_slice(&self.action_utilization_bps_sum.to_le_bytes());
        out
    }

    /// Decode a `snapshot_bytes` FeeSchedule section.
    pub fn from_snapshot_bytes(bytes: &[u8]) -> Result<Self, FeeError> {
        if bytes.len() != 8 + 1 + 8 + 16 || &bytes[..8] != b"LECFEE1\0" {
            return Err(FeeError::Overflow);
        }
        let step = bytes[8];
        if step > FEE_MAX_STEP {
            return Err(FeeError::StepOutOfRange(step));
        }
        let blocks_in_interval = u64::from_le_bytes(bytes[9..17].try_into().unwrap());
        let action_utilization_bps_sum = u128::from_le_bytes(bytes[17..33].try_into().unwrap());
        Ok(FeeSchedule {
            step,
            blocks_in_interval,
            action_utilization_bps_sum,
        })
    }

    /// Record one block's fee-interval utilization (bps of `MAX_BLOCK_ACTIONS`, 0..=10,000).
    /// Returns `Some(new_schedule)` when the interval boundary (`FEE_ADJUST_INTERVAL_BLOCKS`)
    /// is reached and the step adjusts: average utilization > 75% steps up, < 25% steps down.
    pub fn record_block(&mut self, utilization_bps: u32) -> Option<FeeSchedule> {
        let util = core::cmp::min(utilization_bps, 10_000) as u128;
        self.blocks_in_interval += 1;
        self.action_utilization_bps_sum += util;
        if self.blocks_in_interval < FEE_ADJUST_INTERVAL_BLOCKS {
            return None;
        }
        let avg_bps = (self.action_utilization_bps_sum / self.blocks_in_interval as u128) as u32;
        self.blocks_in_interval = 0;
        self.action_utilization_bps_sum = 0;
        if avg_bps > 7_500 && self.step < FEE_MAX_STEP {
            self.step += 1;
        } else if avg_bps < 2_500 && self.step > 0 {
            self.step -= 1;
        }
        Some(*self)
    }
}
