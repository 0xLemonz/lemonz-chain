//! Phase 9B **`LECW2`** v2 witness support for the wasm prover.
//!
//! The canonical codec lives in `lec_groth16_shielded::v2::witness` (shared with the
//! fixture exporter and the Rust test suite); this module re-exports it and maps its
//! `Lecw2Error` into the crate's [`ProverError`] (`E-1113 <KIND>: <detail>`).

use crate::error::{e1113, ProverError};
use lec_groth16_shielded::v2::witness::Lecw2Error;
pub use lec_groth16_shielded::v2::witness::{
    encode_lecw2_k2, parse_lecw2_k2 as parse_lecw2_k2_raw, wipe_action_witness_v2, wipe_bytes,
    wipe_fr_v2, ParsedWitnessV2, LECW2_ACTION_BYTES, LECW2_HEADER_BYTES, LECW2_K2_BYTES,
    LECW2_KIND_K2, LECW2_MAGIC, LECW2_VERSION,
};

/// Map a `Lecw2Error` into the crate's fail-closed `E-1113` error.
pub fn map_lecw2_error(err: Lecw2Error) -> ProverError {
    e1113(err.kind, err.detail)
}

/// Parse and validate a canonical K = 2 `LECW2` witness (2,667 B) → `E-1113 <KIND>`.
pub fn parse_lecw2_k2(bytes: &[u8]) -> Result<ParsedWitnessV2, ProverError> {
    parse_lecw2_k2_raw(bytes).map_err(map_lecw2_error)
}
