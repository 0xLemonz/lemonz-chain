#![forbid(unsafe_code)]
//! `lec-compliance` — optional, off-consensus compliance layer (Blueprint §9).
//!
//! Nothing in this crate can gate core consensus: every module is an opt-in service /
//! verifier living *outside* the STF.

pub mod asp;
pub mod disclosure;
pub mod error;
pub mod intents;
pub mod por;
pub mod swap;

pub use error::ComplianceError;
