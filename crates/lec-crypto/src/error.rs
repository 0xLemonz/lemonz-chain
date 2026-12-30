//! Crypto error taxonomy (`E-0301`, ...) and the `Observed<T>` wrapper.
//!
//! Invariant (Blueprint §0.3 #5): a decryption error is never reported as `0` or an empty
//! note; it is `Observed::Unknown(E-0301)`.

use core::fmt;

/// Crypto error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoError {
    /// Decryption failed (decap / AEAD / commitment mismatch) — `E-0301`.
    DecryptionFailed,
    /// Invalid canonical encoding of a field element / point / signature.
    InvalidEncoding(&'static str),
    /// Point not on curve or invalid identity.
    InvalidPoint,
    /// Invalid scalar encoding.
    InvalidScalar,
    /// Kemeleon encoding/decoding failure.
    KemeleonInvalid(&'static str),
    /// KEM operation failure.
    KemFailure,
    /// AEAD failure.
    AeadFailure,
    /// Invalid address material for encryption.
    InvalidRecipient(&'static str),
    /// Invalid key derivation input.
    InvalidKeyMaterial(&'static str),
    /// Low-order / non-contributory ephemeral X25519 key (C-3/E-1).
    InvalidEphemeralKey,
}

impl CryptoError {
    pub const fn code(&self) -> &'static str {
        match self {
            CryptoError::DecryptionFailed => "E-0301",
            CryptoError::InvalidEncoding(_)
            | CryptoError::InvalidPoint
            | CryptoError::InvalidScalar => "E-0302",
            CryptoError::KemeleonInvalid(_) => "E-0303",
            CryptoError::KemFailure | CryptoError::AeadFailure => "E-0301",
            CryptoError::InvalidRecipient(_)
            | CryptoError::InvalidKeyMaterial(_)
            | CryptoError::InvalidEphemeralKey => "E-0304",
        }
    }
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::DecryptionFailed => write!(f, "E-0301: note decryption failed"),
            CryptoError::InvalidEncoding(s) => write!(f, "E-0302: invalid encoding: {s}"),
            CryptoError::InvalidPoint => write!(f, "E-0302: invalid curve point"),
            CryptoError::InvalidScalar => write!(f, "E-0302: invalid scalar"),
            CryptoError::KemeleonInvalid(s) => write!(f, "E-0303: invalid Kemeleon encoding: {s}"),
            CryptoError::KemFailure => write!(f, "E-0301: KEM failure"),
            CryptoError::AeadFailure => write!(f, "E-0301: AEAD failure"),
            CryptoError::InvalidRecipient(s) => write!(f, "E-0304: invalid recipient: {s}"),
            CryptoError::InvalidKeyMaterial(s) => write!(f, "E-0304: invalid key material: {s}"),
            CryptoError::InvalidEphemeralKey => {
                write!(f, "E-0304: non-contributory ephemeral X25519 key")
            }
        }
    }
}

impl std::error::Error for CryptoError {}

/// Observation wrapper: a decryption result is either a real value or `Unknown(code)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Observed<T> {
    Known(T),
    Unknown(&'static str),
}

impl<T> Observed<T> {
    pub fn known(self) -> Option<T> {
        match self {
            Observed::Known(v) => Some(v),
            Observed::Unknown(_) => None,
        }
    }

    pub fn is_unknown(&self) -> bool {
        matches!(self, Observed::Unknown(_))
    }

    pub fn code(&self) -> Option<&'static str> {
        match self {
            Observed::Known(_) => None,
            Observed::Unknown(c) => Some(c),
        }
    }
}
