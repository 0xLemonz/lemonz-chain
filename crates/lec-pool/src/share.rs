//! Real Equihash(144,5) share verification (`LemonzPoW_144_5`) for pool workers.
//!
//! * The pool never trusts a client-claimed hash. Every share is re-verified with the
//!   pure-Rust `lec_pow::verify_solution` (32 BLAKE2b-144 leaf hashes + XOR, <1 ms) and
//!   its canonical `pow_hash = BLAKE2b-256(I || solution)` is compared against the
//!   pool's `share_target` (which is always ≥ the block `target`, i.e. easier).
//! * A share whose `pow_hash <= block_target` is a **block candidate**: the pool
//!   completes the full consensus header (`header_prefix || solution`) and submits it
//!   through `submitblock` with the template transactions.
//! * Share "work" is `floor(2^256 / share_target)` Equihash attempts, each attempt
//!   costing `2^25` leaf hashes (the Equihash(144,5) initial index space).

use crate::error::PoolError;
use lec_pow::equihash::big_endian_le;
use lec_pow::{pow_hash, verify_solution, SOLUTION_BYTES};
use std::time::{Duration, Instant};

/// Number of BLAKE2b leaf hashes inside one Equihash(144,5) attempt (`2^25`).
pub const HASHES_PER_EQUIHASH_ATTEMPT: u128 = 1u128 << 25;
/// Maximum accepted Equihash solution size (canonical 100 bytes).
pub const MAX_SOLUTION_BYTES: usize = SOLUTION_BYTES;
/// Maximum number of live jobs retained by the pool.
pub const MAX_LIVE_JOBS: usize = 16;

/// One mining job derived from a `lemonzd` `getblocktemplate` result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MiningJob {
    /// 16-byte job id: `BLAKE3("LEC-pool-v1-job" || height || prev_hash || timestamp || target)[0..16]`.
    pub job_id: [u8; 16],
    pub height: u64,
    pub epoch: u32,
    pub prev_hash: [u8; 32],
    /// 419-byte canonical header prefix (includes the 32-byte nonce field and solution length).
    pub header_prefix: Vec<u8>,
    pub nonce_offset: usize,
    pub timestamp: u64,
    pub block_target: [u8; 32],
    pub share_target: [u8; 32],
    pub txs_hex: Vec<String>,
    pub subsidy_lem: u64,
    pub note_root: [u8; 32],
    pub created_at: u64,
    /// Set when the chain tip moved past this job's parent.
    pub stale: bool,
}

impl MiningJob {
    /// Build a job from a node template, scaling the block target up by `share_ratio`
    /// so shares are found `share_ratio`× more often than blocks (`share_target >= block_target`).
    #[allow(clippy::too_many_arguments)]
    pub fn from_template(
        height: u64,
        epoch: u32,
        prev_hash: [u8; 32],
        header_prefix: Vec<u8>,
        nonce_offset: usize,
        timestamp: u64,
        block_target: [u8; 32],
        share_ratio: u32,
        txs_hex: Vec<String>,
        subsidy_lem: u64,
        created_at: u64,
    ) -> Result<Self, PoolError> {
        if header_prefix.len() < nonce_offset + 32 {
            return Err(PoolError::Encoding(
                "header_prefix shorter than nonce window",
            ));
        }
        if block_target.iter().all(|b| *b == 0) {
            return Err(PoolError::InvalidRequest("zero block target"));
        }
        let share_target = scale_target_up(&block_target, share_ratio.max(1));
        let mut h = blake3::Hasher::new();
        h.update(b"LEC-pool-v1-job");
        h.update(&height.to_le_bytes());
        h.update(&prev_hash);
        h.update(&timestamp.to_le_bytes());
        h.update(&block_target);
        h.update(&share_target);
        let digest = *h.finalize().as_bytes();
        let mut job_id = [0u8; 16];
        job_id.copy_from_slice(&digest[..16]);
        // Extract note_root from the canonical header prefix (offset 117..149).
        let mut note_root = [0u8; 32];
        if header_prefix.len() >= 149 {
            note_root.copy_from_slice(&header_prefix[117..149]);
        }
        Ok(MiningJob {
            job_id,
            height,
            epoch,
            prev_hash,
            header_prefix,
            nonce_offset,
            timestamp,
            block_target,
            share_target,
            txs_hex,
            subsidy_lem,
            note_root,
            created_at,
            stale: false,
        })
    }

    /// Expected Equihash attempts represented by one accepted share (≥ 1).
    pub fn share_attempts(&self) -> u128 {
        work_for_target(&self.share_target)
    }

    /// Hashes represented by one accepted share (`attempts × 2^25`, saturating).
    pub fn share_hashes(&self) -> u128 {
        self.share_attempts()
            .saturating_mul(HASHES_PER_EQUIHASH_ATTEMPT)
    }
}

/// A share submitted by a worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareSubmission {
    pub job_id: [u8; 16],
    pub nonce: [u8; 32],
    /// Canonical 100-byte Equihash(144,5) solution.
    pub solution: Vec<u8>,
}

/// Result of a successful share verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedShare {
    pub pow_hash: [u8; 32],
    /// `pow_hash <= block_target` → full consensus header can be submitted.
    pub block_candidate: bool,
    /// Hashes represented by this share (`share_hashes`).
    pub work_hashes: u128,
    /// Exact full consensus header bytes (`header_prefix || solution`) when a candidate.
    pub full_header: Option<Vec<u8>>,
}

/// Multiply a 256-bit big-endian target by `ratio` (≥ 1), saturating at `2^256 − 1`.
/// The result is always ≥ the input, i.e. an easier target (`share_target >= block_target`).
pub fn scale_target_up(block_target: &[u8; 32], ratio: u32) -> [u8; 32] {
    if ratio <= 1 {
        return *block_target;
    }
    let mut out = *block_target;
    let mut carry: u64 = 0;
    for i in (0..32).rev() {
        let v = out[i] as u64 * ratio as u64 + carry;
        out[i] = (v & 0xff) as u8;
        carry = v >> 8;
    }
    if carry > 0 {
        return [0xffu8; 32];
    }
    out
}

/// `floor(2^256 / target)` clamped to ≥ 1 (expected number of 256-bit hash trials for a hit).
pub fn work_for_target(target: &[u8; 32]) -> u128 {
    if target.iter().all(|b| *b == 0) {
        return u128::MAX;
    }
    if target.iter().all(|b| *b == 0xff) {
        return 1;
    }
    lec_pow::difficulty::work_for_target(target)
        .unwrap_or(1)
        .max(1)
}

/// Build the exact Equihash input for `job` with `nonce` written at `job.nonce_offset`.
pub fn job_input(job: &MiningJob, nonce: &[u8; 32]) -> Result<Vec<u8>, PoolError> {
    let end = job
        .nonce_offset
        .checked_add(32)
        .ok_or(PoolError::Encoding("nonce offset overflow"))?;
    if end > job.header_prefix.len() {
        return Err(PoolError::Encoding("header_prefix too short for nonce"));
    }
    let mut input = job.header_prefix.clone();
    input[job.nonce_offset..end].copy_from_slice(nonce);
    Ok(input)
}

/// Verify a raw Equihash input (header prefix with the nonce already embedded) against
/// the share target and block target. Shared by [`verify_share`] and conformance tests.
pub fn verify_share_input(
    input: &[u8],
    solution: &[u8],
    share_target: &[u8; 32],
    block_target: &[u8; 32],
    work_hashes: u128,
) -> Result<VerifiedShare, PoolError> {
    if solution.len() != SOLUTION_BYTES {
        return Err(PoolError::InvalidShare("solution must be 100 bytes"));
    }
    verify_solution(input, solution)
        .map_err(|_| PoolError::InvalidShare("equihash(144,5) solution failed"))?;
    let hash = pow_hash(input, solution);
    if !big_endian_le(&hash, share_target) {
        return Err(PoolError::InvalidShare("pow_hash above share target"));
    }
    let block_candidate = big_endian_le(&hash, block_target);
    let full_header = if block_candidate {
        let mut full = input.to_vec();
        full.extend_from_slice(solution);
        Some(full)
    } else {
        None
    };
    Ok(VerifiedShare {
        pow_hash: hash,
        block_candidate,
        work_hashes,
        full_header,
    })
}

/// Synchronously verify an Equihash(144,5) share against the job (real work check).
pub fn verify_share(
    job: &MiningJob,
    nonce: &[u8; 32],
    solution: &[u8],
) -> Result<VerifiedShare, PoolError> {
    if job.stale {
        return Err(PoolError::StaleShare);
    }
    if solution.len() != SOLUTION_BYTES {
        return Err(PoolError::InvalidShare("solution must be 100 bytes"));
    }
    let input = job_input(job, nonce)?;
    verify_share_input(
        &input,
        solution,
        &job.share_target,
        &job.block_target,
        job.share_hashes(),
    )
}

/// Timed verification helper (used by benchmarks/tests and the coordinator's metrics).
pub fn verify_share_timed(
    job: &MiningJob,
    nonce: &[u8; 32],
    solution: &[u8],
) -> (Result<VerifiedShare, PoolError>, Duration) {
    let start = Instant::now();
    let result = verify_share(job, nonce, solution);
    (result, start.elapsed())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_scaling_is_easier_and_saturating() {
        // 0x000f… × 256 = 0x0f00… (easier target, one byte shift left).
        let mut t = [0u8; 32];
        t[1] = 0x0f;
        let s = scale_target_up(&t, 256);
        assert!(big_endian_le(&t, &s));
        assert_eq!(s[0], 0x0f);
        assert_eq!(s[1], 0x00);
        assert_eq!(scale_target_up(&[0xff; 32], 8), [0xff; 32]);
        assert_eq!(scale_target_up(&t, 1), t);
        // Overflowing scale saturates to 2^256-1.
        let mut hi = [0u8; 32];
        hi[0] = 0x0f;
        assert_eq!(scale_target_up(&hi, 256), [0xff; 32]);
    }

    #[test]
    fn work_divides_two_pow_256() {
        assert_eq!(work_for_target(&[0xff; 32]), 1);
        let mut t = [0u8; 32];
        t[0] = 0x0f;
        let w = work_for_target(&t);
        assert!(w >= 16);
    }
}
