//! Fail-closed error type shared by the native core and the wasm exports.
//!
//! Wire format (`Display`): `<code> <KIND>: <detail>`, e.g.
//! `E-1113 WITNESS_INVALID: action[0].anchor is not a canonical BN254 Fr (< q)`.
//! On wasm32 the exports convert this into a JS `Error` (`JsError`) with the same
//! string, so the wallet can surface `code` / `KIND` without parsing prose.

use std::fmt;

/// Error returned by every `lec-shielded-prover-wasm` core operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProverError {
    /// Stable `lec_code` (e.g. `E-1109`, `E-1113`).
    pub code: &'static str,
    /// Stable machine-readable kind (e.g. `WITNESS_INVALID`, `PK_PIN_MISMATCH`).
    pub kind: &'static str,
    /// Human-readable detail (never contains secret witness material).
    pub detail: String,
}

impl ProverError {
    /// Build an error from its code, kind and detail.
    pub fn new(code: &'static str, kind: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            kind,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for ProverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.detail.is_empty() {
            write!(f, "{} {}", self.code, self.kind)
        } else {
            write!(f, "{} {}: {}", self.code, self.kind, self.detail)
        }
    }
}

impl std::error::Error for ProverError {}

/// `E-1109` — artifact / key pin or state failure (fail-closed).
pub(crate) fn e1109(kind: &'static str, detail: impl Into<String>) -> ProverError {
    ProverError::new("E-1109", kind, detail)
}

/// `E-1113` — witness / circuit / proof failure (fail-closed).
pub(crate) fn e1113(kind: &'static str, detail: impl Into<String>) -> ProverError {
    ProverError::new("E-1113", kind, detail)
}
