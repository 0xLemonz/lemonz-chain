//! Single-frame wire bucket accounting (Blueprint §3.5, D-03 + Round 3 LOCKED UPDATE).
//!
//! * 2-Action frame bucket: **16,384 B** (16 KB).
//! * 8-Action frame bucket: **32,768 B** (32 KB).
//! * No splitting across frames: a transaction larger than its bucket is rejected (`E-0202`).

use crate::constants::*;
use crate::tx::TxError;

/// Effective hard proof-size limit for a 2-Action bundle:
/// `16,384 - 300 (envelope) - 78 (bundle fixed) - 2×2,393 (actions) - 1,042 (2 memo chunks)`
/// = **10,178 B** (supersedes the Blueprint v1.0 legacy 1,792 B budget per Round 3 lock).
pub const MAX_PROOF_2_ACTION_BYTES: usize = FRAME_BUCKET_2_BYTES
    - TX_ENVELOPE_OVERHEAD_BYTES
    - ACTION_BUNDLE_FIXED_BYTES
    - 2 * ACTION_WIRE_BYTES
    - crate::memo::MEMO_BUNDLE_2_BYTES;

/// Effective hard proof-size limit for an 8-Action bundle:
/// `32,768 - 300 - 78 - 8×2,393 - 4,114` = **9,132 B**.
pub const MAX_PROOF_8_ACTION_BYTES: usize = FRAME_BUCKET_8_BYTES
    - TX_ENVELOPE_OVERHEAD_BYTES
    - ACTION_BUNDLE_FIXED_BYTES
    - 8 * ACTION_WIRE_BYTES
    - crate::memo::MEMO_BUNDLE_8_BYTES;

/// Bucket for a padded action count (`2` → 16,384; `8` → 32,768; `0` transparent-only → 16,384).
pub const fn bucket_for_padded_count(padded_count: u8) -> Result<usize, TxError> {
    match padded_count {
        0 | 2 => Ok(FRAME_BUCKET_2_BYTES),
        8 => Ok(FRAME_BUCKET_8_BYTES),
        other => Err(TxError::InvalidPaddedCount(other)),
    }
}

/// Canonical memo bundle wire bytes for a padded action count (0 when no memo is carried).
pub const fn memo_bundle_bytes(padded_count: u8) -> usize {
    match padded_count {
        2 => crate::memo::MEMO_BUNDLE_2_BYTES,
        8 => crate::memo::MEMO_BUNDLE_8_BYTES,
        _ => 0,
    }
}

/// Maximum proof length that can fit in the single-frame bucket together with a full
/// memo bundle, envelope overhead and all actions.
pub const fn max_proof_bytes(padded_count: u8) -> Result<usize, TxError> {
    match padded_count {
        2 => Ok(MAX_PROOF_2_ACTION_BYTES),
        8 => Ok(MAX_PROOF_8_ACTION_BYTES),
        other => Err(TxError::InvalidPaddedCount(other)),
    }
}

/// Detailed frame accounting for a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameAccounting {
    pub bucket_bytes: usize,
    pub envelope_overhead_bytes: usize,
    pub bundle_fixed_bytes: usize,
    pub action_bytes: usize,
    pub memo_bytes: usize,
    pub proof_bytes: usize,
    pub used_bytes: usize,
    pub remaining_bytes: usize,
}

/// Compute single-frame accounting without the memo bundle (worst case reserves
/// the maximum memo size for the bucket).
pub fn frame_accounting(padded_count: u8, proof_len: usize) -> Result<FrameAccounting, TxError> {
    let bucket = bucket_for_padded_count(padded_count)?;
    let action_bytes = padded_count as usize * ACTION_WIRE_BYTES;
    let memo_bytes = memo_bundle_bytes(padded_count);
    let fixed = TX_ENVELOPE_OVERHEAD_BYTES + ACTION_BUNDLE_FIXED_BYTES + action_bytes + memo_bytes;
    let used = fixed
        .checked_add(proof_len)
        .ok_or(TxError::InvalidProofLen)?;
    if used > bucket {
        return Err(TxError::FrameExceeded { bucket, used });
    }
    Ok(FrameAccounting {
        bucket_bytes: bucket,
        envelope_overhead_bytes: TX_ENVELOPE_OVERHEAD_BYTES,
        bundle_fixed_bytes: ACTION_BUNDLE_FIXED_BYTES,
        action_bytes,
        memo_bytes,
        proof_bytes: proof_len,
        used_bytes: used,
        remaining_bytes: bucket - used,
    })
}
