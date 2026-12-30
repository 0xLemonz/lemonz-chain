//! State error taxonomy.

use core::fmt;

/// Deterministic state / STF error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StateError {
    /// Double spend: nullifier already present (`E-0601`).
    DoubleSpend,
    /// Nullifier outside `[1, p-2]` or leaf index capacity exceeded.
    InvalidNullifier,
    /// Fee mismatch (`E-0603`).
    FeeMismatch { expected: u64, got: u64 },
    /// Anchor invalid / outside window / `AW-M-02` failure (`E-0604`).
    AnchorInvalid(&'static str),
    /// Transaction expired.
    TransactionExpired,
    /// Header / root mismatch.
    RootMismatch(&'static str),
    /// Header height / prev_hash / time invalid.
    InvalidHeader(&'static str),
    /// Tree full (capacity exhausted).
    TreeFull,
    /// Block limit exceeded (bytes/actions/counts).
    LimitExceeded(&'static str),
    /// Value conservation / Turnstile failure (`E-0610`).
    Turnstile(&'static str),
    /// Validator registry error.
    Validator(&'static str),
    /// Arithmetic overflow.
    Overflow,
}

impl StateError {
    pub const fn code(&self) -> &'static str {
        match self {
            StateError::DoubleSpend => "E-0601",
            StateError::InvalidNullifier => "E-0601",
            StateError::FeeMismatch { .. } => "E-0603",
            StateError::AnchorInvalid(_) => "E-0604",
            StateError::TransactionExpired => "E-0605",
            StateError::RootMismatch(_) | StateError::InvalidHeader(_) => "E-0606",
            StateError::Turnstile(_) => "E-0610",
            StateError::TreeFull
            | StateError::LimitExceeded(_)
            | StateError::Validator(_)
            | StateError::Overflow => "E-0611",
        }
    }
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StateError::DoubleSpend => write!(f, "E-0601: double spend: nullifier already in IMT"),
            StateError::InvalidNullifier => write!(f, "E-0601: invalid nullifier"),
            StateError::FeeMismatch { expected, got } => {
                write!(f, "E-0603: fee mismatch: expected {expected}, got {got}")
            }
            StateError::AnchorInvalid(s) => write!(f, "E-0604: anchor invalid: {s}"),
            StateError::TransactionExpired => write!(f, "E-0605: transaction expired"),
            StateError::RootMismatch(s) => write!(f, "E-0606: root mismatch: {s}"),
            StateError::InvalidHeader(s) => write!(f, "E-0606: invalid header: {s}"),
            StateError::TreeFull => write!(f, "E-0611: tree capacity exhausted"),
            StateError::LimitExceeded(s) => write!(f, "E-0611: limit exceeded: {s}"),
            StateError::Turnstile(s) => write!(f, "E-0610: turnstile: {s}"),
            StateError::Validator(s) => write!(f, "E-0611: validator: {s}"),
            StateError::Overflow => write!(f, "E-0611: arithmetic overflow"),
        }
    }
}

impl std::error::Error for StateError {}
