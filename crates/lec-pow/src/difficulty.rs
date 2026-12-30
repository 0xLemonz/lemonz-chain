//! LWMA-1 difficulty adjustment (Blueprint §5.2) and target/chainwork integer math.
//!
//! * `N = 60`, `T_block = 60 s`.
//! * Each recent interval is clamped to `[T/6, 6*T]` = `[10, 360]` seconds.
//! * Newest interval receives weight `L`, oldest weight `1` (Blueprint §5.2:
//!   "newest weight 60").
//! * `D_next = floor(D_prev * T / A)`, clamped to `[D_prev/2, 2*D_prev]`.
//! * `target = floor(2^256 / D)` (256-bit big-endian, at least 1).
//! * `chainwork contribution = floor(2^256 / target)` saturated to `u128`.

use core::fmt;
use lec_primitives::constants::{BLOCK_TIME_SECONDS, LWMA1_N};
use num_bigint::BigUint;
use num_traits::{One, Zero};

/// LWMA-1 error (`E-0602`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LwmaError {
    /// Zero difficulty or zero average solve time.
    ZeroDifficulty,
    /// Zero target cannot be inverted.
    ZeroTarget,
    /// Not enough timestamps to compute an interval (caller should bootstrap).
    InsufficientTimestamps,
    /// Arithmetic overflow.
    Overflow,
}

impl LwmaError {
    pub const fn code(&self) -> &'static str {
        "E-0602"
    }
}

impl fmt::Display for LwmaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LwmaError::ZeroDifficulty => write!(f, "E-0602: LWMA-1 zero difficulty"),
            LwmaError::ZeroTarget => write!(f, "E-0602: LWMA-1 zero target"),
            LwmaError::InsufficientTimestamps => {
                write!(f, "E-0602: LWMA-1 insufficient timestamps")
            }
            LwmaError::Overflow => write!(f, "E-0602: LWMA-1 arithmetic overflow"),
        }
    }
}

impl std::error::Error for LwmaError {}

const TWO_POW_256: [u8; 33] = {
    let mut v = [0u8; 33];
    v[0] = 1; // big-endian 2^256
    v
};

/// Convert a difficulty `D` into `target = floor(2^256 / D)`, clamped to the largest
/// 256-bit value. `D = 0` is an error.
pub fn target_from_difficulty(difficulty: u128) -> Result<[u8; 32], LwmaError> {
    if difficulty == 0 {
        return Err(LwmaError::ZeroDifficulty);
    }
    let two256 = BigUint::from_bytes_be(&TWO_POW_256);
    let d = BigUint::from(difficulty);
    let t = two256 / d;
    let max256 = (BigUint::one() << 256usize) - BigUint::one();
    let t = if t > max256 { max256 } else { t };
    let bytes = t.to_bytes_be();
    let mut out = [0u8; 32];
    let start = 32usize.saturating_sub(bytes.len());
    out[start..].copy_from_slice(&bytes[bytes.len().saturating_sub(32)..]);
    if out.iter().all(|&b| b == 0) {
        out[31] = 1;
    }
    Ok(out)
}

/// Convert a 256-bit big-endian target into `D = floor(2^256 / target)`, saturated to
/// `u128::MAX`. A zero target is an error.
pub fn difficulty_from_target(target: &[u8; 32]) -> Result<u128, LwmaError> {
    if target.iter().all(|&b| b == 0) {
        return Err(LwmaError::ZeroTarget);
    }
    let two256 = BigUint::from_bytes_be(&TWO_POW_256);
    let t = BigUint::from_bytes_be(target);
    let d = two256 / t;
    let max = BigUint::from(u128::MAX);
    let d = if d > max { max } else { d };
    Ok(d.to_u128().unwrap_or(u128::MAX))
}

/// Chainwork contribution for a target: `floor(2^256 / target)` saturated to `u128`.
pub fn work_for_target(target: &[u8; 32]) -> Result<u128, LwmaError> {
    difficulty_from_target(target)
}

/// LWMA-1 next difficulty.
///
/// `timestamps` must be in ascending chronological order and end at the parent block
/// (i.e. the most recent timestamp is `parent.time`). At most `N + 1` entries are used.
/// If fewer than two timestamps are available, the previous difficulty is returned
/// unchanged (genesis bootstrap before the first interval exists).
pub fn lwma1_next_difficulty(prev_difficulty: u128, timestamps: &[u64]) -> Result<u128, LwmaError> {
    if prev_difficulty == 0 {
        return Err(LwmaError::ZeroDifficulty);
    }
    if timestamps.len() < 2 {
        return Ok(prev_difficulty);
    }
    let n = LWMA1_N as usize;
    let max_intervals = timestamps.len() - 1;
    let l = max_intervals.min(n);
    let start = timestamps.len() - l - 1;
    let window = &timestamps[start..];
    if window.len() < 2 {
        return Ok(prev_difficulty);
    }
    let t = BLOCK_TIME_SECONDS as u128;
    let min_step = t / 6;
    let max_step = t * 6;
    let mut weighted_sum: u128 = 0;
    let mut weight_sum: u128 = 0;
    // Newest interval weight L, oldest weight 1 (Blueprint §5.2).
    for i in 1..=l {
        let newer = window[window.len() - i];
        let older = window[window.len() - i - 1];
        let raw = newer.saturating_sub(older) as u128;
        let s = raw.clamp(min_step, max_step);
        let weight = (l - i + 1) as u128;
        weighted_sum = weighted_sum
            .checked_add(s.checked_mul(weight).ok_or(LwmaError::Overflow)?)
            .ok_or(LwmaError::Overflow)?;
        weight_sum = weight_sum.checked_add(weight).ok_or(LwmaError::Overflow)?;
    }
    if weight_sum == 0 || weighted_sum == 0 {
        return Err(LwmaError::ZeroDifficulty);
    }
    let avg = weighted_sum / weight_sum;
    if avg == 0 {
        return Err(LwmaError::ZeroDifficulty);
    }
    let num = prev_difficulty.checked_mul(t).ok_or(LwmaError::Overflow)?;
    let mut next = num / avg;
    if next == 0 {
        next = 1;
    }
    let lower = (prev_difficulty / 2).max(1);
    let upper = prev_difficulty.checked_mul(2).ok_or(LwmaError::Overflow)?;
    Ok(next.clamp(lower, upper))
}

/// LWMA-1 next target derived from parent difficulty and timestamps.
pub fn lwma1_next_target(prev_difficulty: u128, timestamps: &[u64]) -> Result<[u8; 32], LwmaError> {
    let d = lwma1_next_difficulty(prev_difficulty, timestamps)?;
    target_from_difficulty(d)
}

trait BigUintExt {
    fn to_u128(&self) -> Option<u128>;
}

impl BigUintExt for BigUint {
    fn to_u128(&self) -> Option<u128> {
        if self.bits() > 128 {
            return None;
        }
        let bytes = self.to_bytes_le();
        let mut arr = [0u8; 16];
        arr[..bytes.len()].copy_from_slice(&bytes);
        Some(u128::from_le_bytes(arr))
    }
}

// Ensure `Zero` import is used in debug/test builds without warnings.
const _: fn() -> bool = || BigUint::zero() == BigUint::zero();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_difficulty_roundtrip_and_limits() {
        let t = target_from_difficulty(1).unwrap();
        assert_eq!(t, [0xffu8; 32]);
        assert_eq!(difficulty_from_target(&t).unwrap(), 1);
        let t2 = target_from_difficulty(2).unwrap();
        assert_eq!(t2[0], 0x80);
        assert_eq!(t2[1..], [0u8; 31]);
        assert_eq!(difficulty_from_target(&t2).unwrap(), 2);
        let t3 = target_from_difficulty(1u128 << 120).unwrap();
        assert_eq!(t3[14], 1);
        assert_eq!(difficulty_from_target(&t3).unwrap(), 1u128 << 120);
    }

    #[test]
    fn lwma1_steady_60s_keeps_difficulty() {
        let mut ts = Vec::new();
        for i in 0..61u64 {
            ts.push(1_000_000 + i * 60);
        }
        let d = 1_000_000u128;
        assert_eq!(lwma1_next_difficulty(d, &ts).unwrap(), d);
        assert_eq!(lwma1_next_difficulty(d, &ts[..1]).unwrap(), d);
    }

    #[test]
    fn lwma1_fast_blocks_increase_difficulty_clamped_2x() {
        let mut ts = Vec::new();
        for i in 0..61u64 {
            // 10s intervals → clamped minimum, next D = D*60/10 = 6D → clamp 2D.
            ts.push(1_000_000 + i * 10);
        }
        let d = 1000u128;
        assert_eq!(lwma1_next_difficulty(d, &ts).unwrap(), 2000);
    }

    #[test]
    fn lwma1_slow_blocks_decrease_difficulty_clamped_half() {
        let mut ts = Vec::new();
        for i in 0..61u64 {
            // 360s intervals → clamped maximum, next D = D*60/360 = D/6 → clamp D/2.
            ts.push(1_000_000 + i * 1000);
        }
        let d = 1000u128;
        assert_eq!(lwma1_next_difficulty(d, &ts).unwrap(), 500);
    }

    #[test]
    fn rejects_zero_difficulty_and_zero_target() {
        assert_eq!(
            lwma1_next_difficulty(0, &[1, 2]),
            Err(LwmaError::ZeroDifficulty)
        );
        assert_eq!(
            difficulty_from_target(&[0u8; 32]),
            Err(LwmaError::ZeroTarget)
        );
    }
}
