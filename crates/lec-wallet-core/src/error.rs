//! Wallet error taxonomy and `Observed<T>`.

use core::fmt;

/// Wallet error codes (Blueprint §8.1 taxonomy; never `0` for unknown).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WalletError {
    /// Invalid address / checksum (`E-0101` / `E-0102` / `E-0106`).
    InvalidAddress(&'static str),
    /// Invalid URI (`E-0103`..`E-0107`).
    InvalidUri(&'static str),
    /// Insufficient spendable funds (`E-0102`).
    InsufficientFunds,
    /// Amount below dust / zero (`E-0103`).
    InvalidAmount(&'static str),
    /// Transaction builder constraint (shape/inputs) (`E-0201`).
    Build(&'static str),
    /// Proving failure (`E-0205` — one generic code for all proving failures).
    ProvingFailed,
    /// Local verification failed (`E-0204`).
    LocalVerifyFailed(&'static str),
    /// Decryption failed (`E-0301`) — never reported as zero.
    DecryptionFailed,
    /// Incomplete compact data / scan (`E-0403`).
    IncompleteData(&'static str),
    /// Subtree grafting verification mismatch / invalid graft (`E-0402`).
    GraftMismatch(&'static str),
    /// Transport / sync endpoint failure or forbidden endpoint (`E-0404`).
    Transport(&'static str),
    /// Anchor invalid / outside window / AW-M-02 (`E-0604`).
    AnchorInvalid(&'static str),
    /// Vault authentication failure or key error (`E-0701`).
    VaultAuthFailed,
    /// Vault policy violation (e.g. fewer than two wraps) (`E-0702`).
    VaultPolicy(&'static str),
    /// WebAuthn PRF unsupported / failed (`E-0703`).
    PrfUnsupported,
    /// Crypto primitive error (`E-0302`/`E-0304`).
    Crypto(&'static str),
    /// Encoding / codec error (`E-0201`).
    Codec(&'static str),
    /// Arithmetic overflow / out-of-range.
    Overflow,
    /// OS CSPRNG unavailable after retries — fail closed, never all-zero (LW-2).
    RngUnavailable,
}

impl WalletError {
    /// Stable `E-xxxx` code.
    pub const fn code(&self) -> &'static str {
        match self {
            WalletError::InvalidAddress(_) => "E-0101",
            WalletError::InvalidUri(_) => "E-0105",
            WalletError::InsufficientFunds => "E-0102",
            WalletError::InvalidAmount(_) => "E-0103",
            WalletError::Build(_) => "E-0201",
            WalletError::LocalVerifyFailed(_) => "E-0204",
            WalletError::ProvingFailed => "E-0205",
            WalletError::DecryptionFailed => "E-0301",
            WalletError::Crypto(_) => "E-0302",
            WalletError::GraftMismatch(_) => "E-0402",
            WalletError::IncompleteData(_) => "E-0403",
            WalletError::Transport(_) => "E-0404",
            WalletError::Codec(_) => "E-0201",
            WalletError::AnchorInvalid(_) => "E-0604",
            WalletError::VaultAuthFailed => "E-0701",
            WalletError::VaultPolicy(_) => "E-0702",
            WalletError::PrfUnsupported => "E-0703",
            WalletError::Overflow => "E-0611",
            WalletError::RngUnavailable => "E-0304",
        }
    }

    /// Whether retrying later could succeed.
    pub const fn retryable(&self) -> bool {
        matches!(
            self,
            WalletError::Transport(_) | WalletError::IncompleteData(_) | WalletError::ProvingFailed
        )
    }
}

impl fmt::Display for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WalletError::InvalidAddress(s) => write!(f, "E-0101: invalid address: {s}"),
            WalletError::InvalidUri(s) => write!(f, "E-0105: invalid URI: {s}"),
            WalletError::InsufficientFunds => write!(f, "E-0102: insufficient spendable funds"),
            WalletError::InvalidAmount(s) => write!(f, "E-0103: invalid amount: {s}"),
            WalletError::Build(s) => write!(f, "E-0201: transaction build failed: {s}"),
            WalletError::LocalVerifyFailed(s) => write!(f, "E-0204: local verify failed: {s}"),
            WalletError::ProvingFailed => write!(f, "E-0205: proving failed"),
            WalletError::DecryptionFailed => write!(f, "E-0301: note decryption failed"),
            WalletError::Crypto(s) => write!(f, "E-0302: crypto error: {s}"),
            WalletError::GraftMismatch(s) => write!(f, "E-0402: subtree grafting failed: {s}"),
            WalletError::IncompleteData(s) => write!(f, "E-0403: incomplete data: {s}"),
            WalletError::Transport(s) => write!(f, "E-0404: transport error: {s}"),
            WalletError::Codec(s) => write!(f, "E-0201: codec error: {s}"),
            WalletError::AnchorInvalid(s) => write!(f, "E-0604: anchor invalid: {s}"),
            WalletError::VaultAuthFailed => write!(f, "E-0701: vault authentication failed"),
            WalletError::VaultPolicy(s) => write!(f, "E-0702: vault policy: {s}"),
            WalletError::PrfUnsupported => write!(f, "E-0703: WebAuthn PRF unsupported"),
            WalletError::Overflow => write!(f, "E-0611: arithmetic overflow"),
            WalletError::RngUnavailable => {
                write!(f, "E-0304: OS CSPRNG unavailable (fail-closed)")
            }
        }
    }
}

impl std::error::Error for WalletError {}

/// Observation wrapper: every balance / decrypt result is either a proven value or an
/// explicit `Unknown(code)` — never a silent `0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Observed<T> {
    /// Known value.
    Known(T),
    /// Unknown value with a stable error code (`E-xxxx`).
    Unknown(&'static str),
}

impl<T> Observed<T> {
    pub fn known(v: T) -> Self {
        Observed::Known(v)
    }

    pub fn unknown(code: &'static str) -> Self {
        Observed::Unknown(code)
    }

    pub fn from_result(r: Result<T, WalletError>) -> Self {
        match r {
            Ok(v) => Observed::Known(v),
            Err(e) => Observed::Unknown(e.code()),
        }
    }

    pub fn is_unknown(&self) -> bool {
        matches!(self, Observed::Unknown(_))
    }

    pub fn as_ref(&self) -> Observed<&T> {
        match self {
            Observed::Known(v) => Observed::Known(v),
            Observed::Unknown(c) => Observed::Unknown(c),
        }
    }

    pub fn known_value(&self) -> Option<&T> {
        match self {
            Observed::Known(v) => Some(v),
            Observed::Unknown(_) => None,
        }
    }

    pub fn value_or_zero_for_display_is_forbidden(&self) -> Option<T>
    where
        T: Copy + Default,
    {
        match self {
            Observed::Known(v) => Some(*v),
            // Deliberately returns None — callers must render `—`, never `0`.
            Observed::Unknown(_) => None,
        }
    }
}
