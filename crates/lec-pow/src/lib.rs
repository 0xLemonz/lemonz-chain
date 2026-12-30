#![forbid(unsafe_code)]
//! `lec-pow` — Lemonz Chain proof-of-work (Blueprint §5.2, D-06):
//!
//! * 100% pure-Rust Equihash(144,5) with exact personalization `LemonzPoW_144_5`
//!   (BLAKE2b-144 leaf hashes, Wagner solver, 32 × 25-bit canonical 100-byte solution,
//!   <1 ms pure-Rust verifier, BLAKE2b-256 PoW hash against a 256-bit big-endian target).
//! * LWMA-1 difficulty (`N = 60`, `T = 60s`, integer arithmetic, ±2× per-block clamp).
//! * `MTP(11)` and future-timestamp (`<= local + 90s`) validation.
//! * Consensus `BlockHeader` wire/canonical encoding and PoW validation.

pub mod difficulty;
pub mod equihash;
pub mod header;
pub mod solver;

pub use difficulty::{
    difficulty_from_target, lwma1_next_difficulty, lwma1_next_target, target_from_difficulty,
    work_for_target, LwmaError,
};
pub use equihash::{
    inspect_solution, mining_input, pow_hash, verify_pow, verify_solution,
    verify_solution_with_personalization, EquihashError, COLLISION_BITS, EQUIHASH_K, EQUIHASH_N,
    HASH_BYTES, INDEX_BITS, PERSONALIZATION, SOLUTION_BYTES, SOLUTION_INDICES,
};
pub use header::{
    median_time_past, validate_header_timestamp, BlockHeader, HeaderError,
    MAX_FUTURE_DRIFT_SECONDS, MTP_WINDOW,
};
pub use solver::{solve, solve_with_threads, MiningInput, SolverConfig};
