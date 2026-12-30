//! Consensus `BlockHeader` (Blueprint §5.1) with canonical LEC1-style binary encoding,
//! PoW hash binding, MTP(11) and future-timestamp validation.

use crate::equihash::{pow_hash, verify_pow, EquihashError, SOLUTION_BYTES, SOLUTION_INDICES};
use blake3::Hasher;
use core::fmt;

/// Maximum tolerated header timestamp lead over local clock (task brief: `local + 90s`).
pub const MAX_FUTURE_DRIFT_SECONDS: u64 = 90;
/// Median-time-past window size.
pub const MTP_WINDOW: usize = 11;
/// Domain for canonical block identity (distinct from BLAKE2b PoW hash).
pub const BLOCK_HASH_DOMAIN: &str = "LEC-v1-block-header";

/// Header / timestamp / PoW validation error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeaderError {
    /// Invalid encoding / trailing bytes.
    InvalidEncoding(&'static str),
    /// Wrong network / consensus branch.
    WrongNetwork,
    /// Height/prev_hash epoch mismatch.
    InvalidLink(&'static str),
    /// Timestamp not greater than MTP(11) / parent.
    TimestampNotGreaterThanMtp,
    /// Timestamp too far in the future.
    TimestampTooFarInFuture,
    /// Target field is zero.
    ZeroTarget,
    /// Header target does not match expected LWMA-1 target.
    WrongTarget,
    /// Equihash / target failure.
    Pow(EquihashError),
}

impl HeaderError {
    pub const fn code(&self) -> &'static str {
        match self {
            HeaderError::TimestampNotGreaterThanMtp
            | HeaderError::TimestampTooFarInFuture
            | HeaderError::WrongTarget
            | HeaderError::ZeroTarget => "E-0602",
            HeaderError::Pow(e) => e.code(),
            _ => "E-0606",
        }
    }
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HeaderError::InvalidEncoding(s) => write!(f, "E-0606: invalid header encoding: {s}"),
            HeaderError::WrongNetwork => write!(f, "E-0606: wrong network"),
            HeaderError::InvalidLink(s) => write!(f, "E-0606: invalid header link: {s}"),
            HeaderError::TimestampNotGreaterThanMtp => {
                write!(f, "E-0602: timestamp <= MTP(11) / parent time")
            }
            HeaderError::TimestampTooFarInFuture => {
                write!(f, "E-0602: timestamp > local + {MAX_FUTURE_DRIFT_SECONDS}s")
            }
            HeaderError::ZeroTarget => write!(f, "E-0602: zero target"),
            HeaderError::WrongTarget => write!(f, "E-0602: target != LWMA-1 expected target"),
            HeaderError::Pow(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for HeaderError {}

impl From<EquihashError> for HeaderError {
    fn from(value: EquihashError) -> Self {
        HeaderError::Pow(value)
    }
}

/// Byte offset of the 32-byte `nonce` inside `header_without_solution_bytes()`.
pub const NONCE_OFFSET: usize = 4 + 1 + 4 + 8 + 4 + 9 * 32 + 4 + 32 + 8 + 32;
/// Length of `header_without_solution_bytes()` (fixed prefix incl. `solution_len`).
pub const HEADER_PREFIX_LEN: usize = NONCE_OFFSET + 32 + 2;

/// Full consensus header (Blueprint §5.1 verbatim field set).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    pub version: u32,
    pub network_id: u8,
    pub consensus_branch: u32,
    pub height: u64,
    pub epoch: u32,
    pub prev_hash: [u8; 32],
    pub tx_commitment: [u8; 32],
    pub block_auth_commitment: [u8; 32],
    pub note_root: [u8; 32],
    pub nullifier_root: [u8; 32],
    pub subtree_roots_digest: [u8; 32],
    pub value_pools_root: [u8; 32],
    pub turnstile_root: [u8; 32],
    pub validator_set_root: [u8; 32],
    pub finalized_epoch: u32,
    pub finalized_hash: [u8; 32],
    pub timestamp: u64,
    /// 256-bit big-endian target.
    pub target: [u8; 32],
    pub nonce: [u8; 32],
    pub equihash_solution: Vec<u8>,
}

impl BlockHeader {
    /// Canonical bytes of the header **without** the Equihash solution bytes. This is the
    /// exact Equihash `I` input and the PoW-hash prefix. It includes the fixed
    /// `equihash_solution_len` field so the length is bound by the PoW hash.
    pub fn header_without_solution_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 1 + 4 + 8 + 4 + 32 * 8 + 4 + 32 + 8 + 32 + 32 + 2);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.push(self.network_id);
        out.extend_from_slice(&self.consensus_branch.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.prev_hash);
        out.extend_from_slice(&self.tx_commitment);
        out.extend_from_slice(&self.block_auth_commitment);
        out.extend_from_slice(&self.note_root);
        out.extend_from_slice(&self.nullifier_root);
        out.extend_from_slice(&self.subtree_roots_digest);
        out.extend_from_slice(&self.value_pools_root);
        out.extend_from_slice(&self.turnstile_root);
        out.extend_from_slice(&self.validator_set_root);
        out.extend_from_slice(&self.finalized_epoch.to_le_bytes());
        out.extend_from_slice(&self.finalized_hash);
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out.extend_from_slice(&self.target);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&(self.equihash_solution.len() as u16).to_le_bytes());
        out
    }

    /// Exact mining/PoW input: header prefix including nonce, without solution bytes.
    pub fn mining_input(&self) -> Vec<u8> {
        self.header_without_solution_bytes()
    }

    /// Full canonical encoding (prefix || solution bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.header_without_solution_bytes();
        out.extend_from_slice(&self.equihash_solution);
        out
    }

    /// Strict canonical decode; trailing bytes rejected, solution length must be 100.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HeaderError> {
        // Fixed part is 4+1+4+8+4 + 8*32 + 4+32 + 8+32+32+2 = 385 bytes.
        const PREFIX_LEN: usize = 4 + 1 + 4 + 8 + 4 + 9 * 32 + 4 + 32 + 8 + 32 + 32 + 2;
        if bytes.len() < PREFIX_LEN {
            return Err(HeaderError::InvalidEncoding("truncated header"));
        }
        let mut p = 0usize;
        let take = |p: &mut usize, n: usize| -> &[u8] {
            let s = &bytes[*p..*p + n];
            *p += n;
            s
        };
        let version = u32::from_le_bytes(take(&mut p, 4).try_into().unwrap());
        let network_id = take(&mut p, 1)[0];
        let consensus_branch = u32::from_le_bytes(take(&mut p, 4).try_into().unwrap());
        let height = u64::from_le_bytes(take(&mut p, 8).try_into().unwrap());
        let epoch = u32::from_le_bytes(take(&mut p, 4).try_into().unwrap());
        let prev_hash: [u8; 32] = take(&mut p, 32).try_into().unwrap();
        let tx_commitment: [u8; 32] = take(&mut p, 32).try_into().unwrap();
        let block_auth_commitment: [u8; 32] = take(&mut p, 32).try_into().unwrap();
        let note_root: [u8; 32] = take(&mut p, 32).try_into().unwrap();
        let nullifier_root: [u8; 32] = take(&mut p, 32).try_into().unwrap();
        let subtree_roots_digest: [u8; 32] = take(&mut p, 32).try_into().unwrap();
        let value_pools_root: [u8; 32] = take(&mut p, 32).try_into().unwrap();
        let turnstile_root: [u8; 32] = take(&mut p, 32).try_into().unwrap();
        let validator_set_root: [u8; 32] = take(&mut p, 32).try_into().unwrap();
        let finalized_epoch = u32::from_le_bytes(take(&mut p, 4).try_into().unwrap());
        let finalized_hash: [u8; 32] = take(&mut p, 32).try_into().unwrap();
        let timestamp = u64::from_le_bytes(take(&mut p, 8).try_into().unwrap());
        let target: [u8; 32] = take(&mut p, 32).try_into().unwrap();
        let nonce: [u8; 32] = take(&mut p, 32).try_into().unwrap();
        let sol_len = u16::from_le_bytes(take(&mut p, 2).try_into().unwrap()) as usize;
        if sol_len != SOLUTION_BYTES {
            return Err(HeaderError::InvalidEncoding(
                "equihash solution length != 100",
            ));
        }
        if bytes.len() != PREFIX_LEN + sol_len {
            return Err(HeaderError::InvalidEncoding("trailing header bytes"));
        }
        let equihash_solution = bytes[PREFIX_LEN..].to_vec();
        Ok(BlockHeader {
            version,
            network_id,
            consensus_branch,
            height,
            epoch,
            prev_hash,
            tx_commitment,
            block_auth_commitment,
            note_root,
            nullifier_root,
            subtree_roots_digest,
            value_pools_root,
            turnstile_root,
            validator_set_root,
            finalized_epoch,
            finalized_hash,
            timestamp,
            target,
            nonce,
            equihash_solution,
        })
    }

    /// BLAKE3 canonical block identity (used in RPC, storage, checkpoints and fork choice).
    pub fn hash(&self) -> [u8; 32] {
        let mut h = Hasher::new();
        h.update(BLOCK_HASH_DOMAIN.as_bytes());
        h.update(&self.to_bytes());
        *h.finalize().as_bytes()
    }

    /// `BLAKE2b-256(personal=LemonzPoW_144_5, prefix || solution)`.
    pub fn pow_hash(&self) -> [u8; 32] {
        pow_hash(&self.mining_input(), &self.equihash_solution)
    }

    /// Verify consensus link invariants against a parent header.
    pub fn validate_link(&self, parent: &BlockHeader) -> Result<(), HeaderError> {
        if self.network_id != parent.network_id {
            return Err(HeaderError::WrongNetwork);
        }
        if self.consensus_branch != parent.consensus_branch {
            return Err(HeaderError::WrongNetwork);
        }
        if self.height != parent.height + 1 {
            return Err(HeaderError::InvalidLink("height != parent.height + 1"));
        }
        if self.prev_hash != parent.hash() {
            return Err(HeaderError::InvalidLink("prev_hash mismatch"));
        }
        if self.epoch as u64 != self.height / lec_primitives::constants::EPOCH_BLOCKS {
            return Err(HeaderError::InvalidLink("epoch != height / 60"));
        }
        Ok(())
    }

    /// Validate MTP(11) and future drift against `parent_times` (ascending, ending at parent)
    /// and local clock `now_unix`.
    pub fn validate_timestamp(
        &self,
        parent_times: &[u64],
        now_unix: u64,
    ) -> Result<(), HeaderError> {
        validate_header_timestamp(self.timestamp, parent_times, now_unix)
    }

    /// Full PoW check against the expected target: target field must equal `expected_target`
    /// and solution must verify and produce `pow_hash <= target`.
    pub fn validate_pow(&self, expected_target: &[u8; 32]) -> Result<[u8; 32], HeaderError> {
        if self.equihash_solution.len() != SOLUTION_BYTES {
            return Err(HeaderError::InvalidEncoding(
                "equihash solution length != 100",
            ));
        }
        if self.target.iter().all(|&b| b == 0) {
            return Err(HeaderError::ZeroTarget);
        }
        if &self.target != expected_target {
            return Err(HeaderError::WrongTarget);
        }
        let pow = verify_pow(&self.mining_input(), &self.equihash_solution, &self.target)?;
        Ok(pow)
    }
}

/// Median-time-past over the last up to 11 timestamps. For an even count the upper-middle
/// value is returned, matching Bitcoin's median-of-window convention.
pub fn median_time_past(parent_times: &[u64]) -> Option<u64> {
    if parent_times.is_empty() {
        return None;
    }
    let start = parent_times.len().saturating_sub(MTP_WINDOW);
    let mut window = parent_times[start..].to_vec();
    window.sort_unstable();
    Some(window[window.len() / 2])
}

/// Validate a candidate block timestamp: `timestamp > MTP(11)` (and strictly greater than
/// the direct parent time), and `timestamp <= now_unix + 90`.
pub fn validate_header_timestamp(
    timestamp: u64,
    parent_times: &[u64],
    now_unix: u64,
) -> Result<(), HeaderError> {
    if let Some(parent_time) = parent_times.last().copied() {
        if timestamp <= parent_time {
            return Err(HeaderError::TimestampNotGreaterThanMtp);
        }
    }
    if let Some(mtp) = median_time_past(parent_times) {
        if timestamp <= mtp {
            return Err(HeaderError::TimestampNotGreaterThanMtp);
        }
    }
    let max_allowed = now_unix.saturating_add(MAX_FUTURE_DRIFT_SECONDS);
    if timestamp > max_allowed {
        return Err(HeaderError::TimestampTooFarInFuture);
    }
    Ok(())
}

/// Sanity: solution indices constant used in docs.
pub const SOLUTION_INDEX_COUNT: usize = SOLUTION_INDICES;
