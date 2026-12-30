#![forbid(unsafe_code)]
//! `lec-state` — Lemonz Chain state primitives (Blueprint §4):
//!
//! * `merkle`: Note Commitment Tree (depth 32) with `SubtreeRoots` at depth 16.
//! * `frontier`: `BatchFrontier` — batch-append NCT frontier (equivalence + atomicity).
//! * `imt`: Nullifier Indexed Merkle Tree (depth 32, sentinels `0` and `p-1`) with
//!   non-membership proofs and insertion.
//! * `anchor`: `AnchorRef`, `AnchorRing` (last 1,440 + inclusive boundary) and `AW-M-02`
//!   validation with `block_time`.
//! * `stf`: deterministic State Transition Function, nullable-anchor checks, Turnstile
//!   invariants, subsidy settlement and slash handling.

pub mod anchor;
pub mod error;
pub mod frontier;
pub mod imt;
pub mod merkle;
pub mod stf;

pub use error::StateError;
pub use stf::ChainStateSnapshot;
