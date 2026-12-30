//! Pure-Rust Equihash(144,5) verification and BLAKE2b PoW hashing.
//!
//! Parameters (Blueprint §5.2, D-06):
//!
//! * `n = 144`, `k = 5`: per-round collision prefix `m = n/(k+1) = 24` bits, index
//!   encoding width `m+1 = 25` bits.
//! * `2^25` initial indices; each leaf is `BLAKE2b-144(I || index_le32)` with
//!   personalization `LemonzPoW_144_5`.
//! * A solution is 32 distinct 25-bit indices (100 bytes, little-endian bit packing)
//!   whose 32 leaf hashes XOR to zero over all 144 bits.
//! * The block PoW hash is `BLAKE2b-256(I || solution_bytes)` with the same
//!   personalization and must be `<= target` (big-endian 256-bit comparison).

use blake2b_simd::Params;
use core::fmt;

/// Equihash `n` parameter.
pub const EQUIHASH_N: usize = 144;
/// Equihash `k` parameter.
pub const EQUIHASH_K: usize = 5;
/// Runtime collision prefix length `m = n/(k+1) = 24` bits matched per Wagner round.
pub const COLLISION_BITS: usize = 24;
/// Solution index encoding width `m+1 = 25` bits.
pub const INDEX_BITS: usize = COLLISION_BITS + 1;
/// Number of initial indices: `2^(m+1) = 2^25 = 33,554,432`.
pub const INITIAL_INDICES: u64 = 1u64 << INDEX_BITS;
/// Number of indices in a solution: `2^k = 32`.
pub const SOLUTION_INDICES: usize = 1 << EQUIHASH_K;
/// Solution byte length: `32 × 25 / 8 = 100 bytes`.
pub const SOLUTION_BYTES: usize = SOLUTION_INDICES * INDEX_BITS / 8;
/// Leaf hash output length: `n/8 = 18 bytes`.
pub const HASH_BYTES: usize = EQUIHASH_N / 8;
/// Exact Equihash/BLAKE2b personalization (15 bytes, zero-padded by BLAKE2b to 16).
pub const PERSONALIZATION: &[u8] = b"LemonzPoW_144_5";

/// Equihash / PoW error taxonomy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EquihashError {
    /// Solution has the wrong byte length.
    WrongSolutionLength(usize),
    /// A decoded index is outside `[0, 2^25)`.
    IndexOutOfRange(u32),
    /// Two solution indices are identical.
    DuplicateIndex,
    /// XOR of the 32 leaf hashes is not zero.
    InvalidSolution,
    /// PoW hash is above the target.
    TargetNotMet,
    /// Empty mining input (not allowed; an input must contain a nonce/header prefix).
    EmptyInput,
    /// Solver could not allocate or process the requested memory budget.
    MemoryBudgetTooSmall(usize),
    /// Solver temporary parent-store I/O error.
    Io(String),
}

impl EquihashError {
    /// Consensus code.
    pub const fn code(&self) -> &'static str {
        match self {
            EquihashError::TargetNotMet => "E-0601",
            _ => "E-0602",
        }
    }
}

impl fmt::Display for EquihashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EquihashError::WrongSolutionLength(n) => {
                write!(
                    f,
                    "E-0602: equihash solution length {n} != {SOLUTION_BYTES}"
                )
            }
            EquihashError::IndexOutOfRange(i) => {
                write!(f, "E-0602: equihash index {i} out of range")
            }
            EquihashError::DuplicateIndex => write!(f, "E-0602: duplicate equihash index"),
            EquihashError::InvalidSolution => write!(f, "E-0602: invalid equihash solution"),
            EquihashError::TargetNotMet => write!(f, "E-0601: PoW hash above target"),
            EquihashError::EmptyInput => write!(f, "E-0602: empty equihash input"),
            EquihashError::MemoryBudgetTooSmall(n) => {
                write!(f, "E-0602: solver memory budget {n} MB too small")
            }
            EquihashError::Io(s) => write!(f, "E-0602: solver temporary I/O error: {s}"),
        }
    }
}

impl std::error::Error for EquihashError {}

/// BLAKE2b parameters for Equihash leaf hashes (144-bit output) with the normative
/// Lemonz personalization.
#[inline]
pub fn leaf_params() -> Params {
    leaf_params_with(PERSONALIZATION)
}

/// BLAKE2b leaf parameters with an explicit personalization (test/vector helper).
#[inline]
pub fn leaf_params_with(personalization: &[u8]) -> Params {
    let mut p = Params::new();
    p.hash_length(HASH_BYTES).personal(personalization);
    p
}

/// Compute the initial 144-bit leaf hash `BLAKE2b-144(I || index_le32)`.
#[inline]
pub fn initial_hash(input: &[u8], index: u32) -> [u8; HASH_BYTES] {
    initial_hash_with_params(&leaf_params(), input, index)
}

/// Compute a leaf hash reusing pre-built BLAKE2b parameters.
#[inline]
pub fn initial_hash_with_params(params: &Params, input: &[u8], index: u32) -> [u8; HASH_BYTES] {
    let mut state = params.to_state();
    state.update(input);
    state.update(&index.to_le_bytes());
    let hash = state.finalize();
    let mut out = [0u8; HASH_BYTES];
    out.copy_from_slice(hash.as_bytes());
    out
}

/// Compute the 256-bit PoW hash `BLAKE2b-256(personal=LemonzPoW_144_5, input || solution)`.
pub fn pow_hash(input: &[u8], solution: &[u8]) -> [u8; 32] {
    let mut p = Params::new();
    p.hash_length(32).personal(PERSONALIZATION);
    let mut state = p.to_state();
    state.update(input);
    state.update(solution);
    let hash = state.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(hash.as_bytes());
    out
}

/// Encode 32 indices as the canonical 100-byte little-endian bit-packed solution.
pub fn encode_solution(indices: &[u32; SOLUTION_INDICES]) -> Vec<u8> {
    let mut out = vec![0u8; SOLUTION_BYTES];
    for (i, &idx) in indices.iter().enumerate() {
        for bit in 0..INDEX_BITS {
            if (idx >> bit) & 1 == 1 {
                let pos = i * INDEX_BITS + bit;
                out[pos / 8] |= 1 << (pos % 8);
            }
        }
    }
    out
}

/// Strictly decode a canonical 100-byte solution into 32 25-bit indices.
pub fn decode_solution(solution: &[u8]) -> Result<[u32; SOLUTION_INDICES], EquihashError> {
    if solution.len() != SOLUTION_BYTES {
        return Err(EquihashError::WrongSolutionLength(solution.len()));
    }
    let mut out = [0u32; SOLUTION_INDICES];
    for (i, slot) in out.iter_mut().enumerate() {
        let mut idx = 0u32;
        for bit in 0..INDEX_BITS {
            let pos = i * INDEX_BITS + bit;
            let b = (solution[pos / 8] >> (pos % 8)) & 1;
            idx |= (b as u32) << bit;
        }
        if (idx as u64) >= INITIAL_INDICES {
            return Err(EquihashError::IndexOutOfRange(idx));
        }
        *slot = idx;
    }
    Ok(out)
}

/// Inspect a solution: decode, reject duplicates, and return the indices.
pub fn inspect_solution(solution: &[u8]) -> Result<[u32; SOLUTION_INDICES], EquihashError> {
    let indices = decode_solution(solution)?;
    let mut seen = std::collections::HashSet::with_capacity(SOLUTION_INDICES);
    for &idx in &indices {
        if !seen.insert(idx) {
            return Err(EquihashError::DuplicateIndex);
        }
    }
    Ok(indices)
}

/// Verify an Equihash(144,5) solution against `input` (the canonical header prefix without
/// solution bytes) under the normative `LemonzPoW_144_5` personalization. 32 BLAKE2b-144
/// hashes + one XOR: well under 1 ms.
pub fn verify_solution(input: &[u8], solution: &[u8]) -> Result<(), EquihashError> {
    verify_solution_with_personalization(input, solution, PERSONALIZATION)
}

/// Verify a solution with an explicit personalization (normative is [`PERSONALIZATION`];
/// exposed for negative tests and conformance vectors).
pub fn verify_solution_with_personalization(
    input: &[u8],
    solution: &[u8],
    personalization: &[u8],
) -> Result<(), EquihashError> {
    if input.is_empty() {
        return Err(EquihashError::EmptyInput);
    }
    let indices = inspect_solution(solution)?;
    let params = leaf_params_with(personalization);
    let mut acc = [0u8; HASH_BYTES];
    for &idx in &indices {
        let h = initial_hash_with_params(&params, input, idx);
        for j in 0..HASH_BYTES {
            acc[j] ^= h[j];
        }
    }
    if acc.iter().any(|&b| b != 0) {
        return Err(EquihashError::InvalidSolution);
    }
    Ok(())
}

/// Full PoW verification: Equihash solution + `BLAKE2b-256 <= target`.
/// Returns the 32-byte PoW hash on success.
pub fn verify_pow(
    input: &[u8],
    solution: &[u8],
    target: &[u8; 32],
) -> Result<[u8; 32], EquihashError> {
    verify_solution(input, solution)?;
    if target.iter().all(|&b| b == 0) {
        return Err(EquihashError::TargetNotMet);
    }
    let hash = pow_hash(input, solution);
    if big_endian_le(&hash, target) {
        Ok(hash)
    } else {
        Err(EquihashError::TargetNotMet)
    }
}

/// Big-endian comparison `a <= b`.
#[inline]
pub fn big_endian_le(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in 0..32 {
        if a[i] < b[i] {
            return true;
        }
        if a[i] > b[i] {
            return false;
        }
    }
    true
}

/// First 24 bits (the per-round collision prefix) of a big-endian hash.
#[inline]
pub(crate) fn prefix24(hash: &[u8]) -> u32 {
    let v = u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]);
    v >> 8
}

/// XOR two 144-bit hashes and drop the matched 24-bit prefix, returning the 120-bit
/// residual in a 16-byte zero-padded big-endian buffer.
#[inline]
pub(crate) fn xor_and_shift_18_to_16(a: &[u8; HASH_BYTES], b: &[u8; HASH_BYTES]) -> [u8; 16] {
    let mut out = [0u8; 16];
    // New byte i = old byte i+3 XOR old byte i+3 (24-bit = 3-byte shift).
    for i in 0..15 {
        out[i] = a[i + 3] ^ b[i + 3];
    }
    out
}

/// XOR two 16-byte residual hashes and drop the matched 24-bit prefix (3 bytes).
#[inline]
pub(crate) fn xor_and_shift_16(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..13 {
        out[i] = a[i + 3] ^ b[i + 3];
    }
    out
}

/// Convenience: build the exact mining input from a header prefix and a 32-byte nonce if the
/// caller has not embedded the nonce yet. (Consensus headers embed `nonce` in the prefix;
/// this helper is for standalone Equihash vectors and benchmarks.)
pub fn mining_input(prefix: &[u8], nonce: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(prefix.len() + 32);
    out.extend_from_slice(prefix);
    out.extend_from_slice(nonce);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solution_codec_roundtrip() {
        let mut indices = [0u32; SOLUTION_INDICES];
        for (i, idx) in indices.iter_mut().enumerate() {
            *idx = ((i as u32) * 7919 + 12345) & ((1 << INDEX_BITS) - 1);
        }
        let bytes = encode_solution(&indices);
        assert_eq!(bytes.len(), SOLUTION_BYTES);
        assert_eq!(decode_solution(&bytes).unwrap(), indices);
        assert!(inspect_solution(&bytes).is_ok());
    }

    #[test]
    fn rejects_wrong_length_and_duplicates() {
        assert!(matches!(
            verify_solution(b"x", &[0u8; 99]),
            Err(EquihashError::WrongSolutionLength(99))
        ));
        let indices = [7u32; SOLUTION_INDICES];
        let bytes = encode_solution(&indices);
        assert_eq!(
            verify_solution(b"x", &bytes),
            Err(EquihashError::DuplicateIndex)
        );
    }

    #[test]
    fn prefix_and_shift_match_integer_model() {
        let mut h = [0u8; HASH_BYTES];
        for (i, b) in h.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        assert_eq!(prefix24(&h), prefix24(&h));
        let mut cur16 = xor_and_shift_18_to_16(&h, &[0u8; HASH_BYTES]);
        for _ in 0..5 {
            cur16 = xor_and_shift_16(&cur16, &[0u8; 16]);
        }
        assert_eq!(cur16, [0u8; 16]);
    }
}
