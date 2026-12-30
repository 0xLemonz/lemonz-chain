//! ZIP-32 hardened-only key derivation (`m / 32' / 19525' / account' / child'`) and
//! `zu...` / `tu...` address generation (Blueprint §3.2, §3.3).
//!
//! Only **hardened** child derivation exists. Any non-hardened segment is rejected with
//! `E-0304` at parse time. Public APIs never return `ask` and `ivk` together:
//! [`WalletAccount`] exposes only address generation, viewing material (`ivk`/`ovk`/`nk`)
//! and an opaque signer handle; `Debug` is redacted.

use crate::error::WalletError;
use core::fmt;
use lec_crypto::keys::{derive_account_keys, AccountKeys, DecryptionMaterial};
use lec_crypto::note::{compute_pk_d, derive_diversifier};
use lec_primitives::address::{TransparentAddress, UnifiedAddress};
use lec_primitives::constants::Network;
use lec_primitives::hash;
use zeroize::Zeroize;

/// SLIP-44-style hardened purpose for Lemonz Chain.
pub const KEY_PURPOSE: u32 = 32;
/// Lemonz Chain coin type (`0x4C45` = "LE").
pub const COIN_TYPE: u32 = 19_525;
/// Highest hardened index allowed by BIP-32 (`2^31 - 1`).
pub const HARDENED_MAX: u32 = 0x7fff_ffff;

/// Child index for spend authority (`ask`, `nk`, `ak`, `qsk`).
pub const CHILD_SPEND: u8 = 0;
/// Child index for viewing authority (`ivk`, `ovk`).
pub const CHILD_VIEWING: u8 = 1;
/// Child index for X25519 static note-encryption key.
pub const CHILD_X25519: u8 = 2;
/// Child index for ML-KEM-1024 seed (`d || z`).
pub const CHILD_MLKEM: u8 = 3;
/// Child index for PQ recovery key (`qsk`, `qk`).
pub const CHILD_PQ_RECOVERY: u8 = 4;
/// Child index for transparent / stake / coinbase key (`tu`).
pub const CHILD_TRANSPARENT: u8 = 5;

/// Domain separating the per-account hardened derivation from the base account.
pub const D_ZIP32_ACCOUNT: &str = "LEC-v1-zip32-account-hardened";

/// A strict ZIP-32 path (`m/32'/19525'/account'/child'`). Hardened only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyPath {
    pub purpose: u32,
    pub coin_type: u32,
    pub account: u32,
    pub child: u8,
}

impl KeyPath {
    /// Account-level path `m/32'/19525'/account'/0'` (spend child by default).
    pub fn account(account: u32) -> Result<Self, WalletError> {
        if account > HARDENED_MAX {
            return Err(WalletError::Crypto(
                "E-0304: account index above hardened range",
            ));
        }
        Ok(KeyPath {
            purpose: KEY_PURPOSE,
            coin_type: COIN_TYPE,
            account,
            child: CHILD_SPEND,
        })
    }

    /// Replace the leaf child index (`0..=5`).
    pub fn child(mut self, child: u8) -> Result<Self, WalletError> {
        if child > CHILD_TRANSPARENT {
            return Err(WalletError::Crypto("E-0304: unknown key child index"));
        }
        self.child = child;
        Ok(self)
    }

    /// Parse `m/32'/19525'/account'/child'`. Non-hardened segments are rejected.
    pub fn parse(s: &str) -> Result<Self, WalletError> {
        let mut parts = s.split('/');
        if parts.next() != Some("m") {
            return Err(WalletError::Crypto("E-0304: key path must start with m"));
        }
        let mut vals: Vec<u32> = Vec::with_capacity(4);
        for seg in parts {
            if seg.is_empty() {
                return Err(WalletError::Crypto("E-0304: empty key path segment"));
            }
            let Some(num) = seg.strip_suffix('\'') else {
                return Err(WalletError::Crypto(
                    "E-0304: non-hardened derivation is forbidden",
                ));
            };
            if num.is_empty() || num.len() > 10 || !num.bytes().all(|b| b.is_ascii_digit()) {
                return Err(WalletError::Crypto("E-0304: bad key path index"));
            }
            let v: u32 = num
                .parse()
                .map_err(|_| WalletError::Crypto("E-0304: key path index overflow"))?;
            if v > HARDENED_MAX {
                return Err(WalletError::Crypto(
                    "E-0304: key path index above hardened range",
                ));
            }
            vals.push(v);
        }
        if vals.len() != 4 {
            return Err(WalletError::Crypto(
                "E-0304: key path must have exactly 4 segments",
            ));
        }
        if vals[0] != KEY_PURPOSE {
            return Err(WalletError::Crypto("E-0304: purpose must be 32'"));
        }
        if vals[1] != COIN_TYPE {
            return Err(WalletError::Crypto("E-0304: coin type must be 19525'"));
        }
        if vals[3] > CHILD_TRANSPARENT as u32 {
            return Err(WalletError::Crypto("E-0304: unknown key child index"));
        }
        Ok(KeyPath {
            purpose: vals[0],
            coin_type: vals[1],
            account: vals[2],
            child: vals[3] as u8,
        })
    }

    /// Canonical string `m/32'/19525'/account'/child'`.
    pub fn render(&self) -> String {
        format!(
            "m/{}'/{}'/{}'/{}'",
            self.purpose, self.coin_type, self.account, self.child
        )
    }

    /// Canonical path bytes for hashing.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(&self.purpose.to_le_bytes());
        out.extend_from_slice(&self.coin_type.to_le_bytes());
        out.extend_from_slice(&self.account.to_le_bytes());
        out.push(self.child);
        out
    }
}

/// Derive the hardened account seed for `m/32'/19525'/account'`.
///
/// Account `0` uses the wallet seed directly so it stays byte-identical with
/// `lec_crypto::keys::derive_account_keys(seed)` (and all Phase A–D fixtures).
/// Higher accounts are derived with a hardened BLAKE3 CKD step
/// (`LEC-v1-zip32-account-hardened`), never a non-hardened step.
pub fn zip32_account_seed(seed: &[u8; 32], account: u32) -> Result<[u8; 32], WalletError> {
    if account > HARDENED_MAX {
        return Err(WalletError::Crypto(
            "E-0304: account index above hardened range",
        ));
    }
    if account == 0 {
        return Ok(*seed);
    }
    let path = KeyPath::account(account)?;
    Ok(hash::domain_hash(
        D_ZIP32_ACCOUNT,
        &[seed, &path.to_bytes()],
    ))
}

/// A wallet account: path metadata + spending/viewing key bundle.
///
/// `Debug` never prints secret material. The inner keys are zeroized on drop by
/// `lec-crypto`.
pub struct WalletAccount {
    pub(crate) path: KeyPath,
    pub(crate) keys: AccountKeys,
}

impl fmt::Debug for WalletAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletAccount")
            .field("path", &self.path.render())
            .field("spending", &"<redacted>")
            .field("viewing", &"<redacted>")
            .finish()
    }
}

/// Viewing-only handle returned to scanners. Never contains spend authority.
#[derive(Clone)]
pub struct ViewingHandle {
    pub path: KeyPath,
    pub material: DecryptionMaterial,
    pub ivk: pasta_curves::Fq,
    pub ak: [u8; 32],
    pub x25519_pk: [u8; 32],
    pub qk: [u8; 32],
    pub mlkem_ek_kemeleon: [u8; 1568],
}

impl fmt::Debug for ViewingHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ViewingHandle")
            .field("path", &self.path.render())
            .field("ivk", &"<redacted>")
            .field("material", &"<redacted>")
            .finish()
    }
}

impl WalletAccount {
    /// Derive an account from a 256-bit seed using the hardened ZIP-32 path.
    pub fn from_seed(seed: &[u8; 32], account: u32) -> Result<Self, WalletError> {
        let path = KeyPath::account(account)?;
        let acct_seed = zip32_account_seed(seed, account)?;
        let keys = derive_account_keys(&acct_seed).map_err(crypto_err)?;
        let mut s = acct_seed;
        s.zeroize();
        Ok(WalletAccount { path, keys })
    }

    /// Account path `m/32'/19525'/account'/0'`.
    pub fn path(&self) -> KeyPath {
        self.path
    }

    /// Child path label (public metadata only).
    pub fn child_path(&self, child: u8) -> Result<String, WalletError> {
        Ok(self.path.child(child)?.render())
    }

    /// Public spend-authorization key `ak` (compressed Pallas, 32 B).
    pub fn ak_bytes(&self) -> [u8; 32] {
        lec_crypto::field::point_to_bytes(&self.keys.spending.ak)
    }

    /// Shielded unified address (`zu...`/`zut...`) for diversifier `index`.
    pub fn zu_address(&self, network: Network, index: u32) -> Result<String, WalletError> {
        let ua = self
            .keys
            .unified_address(network, index)
            .map_err(crypto_err)?;
        ua.encode(network)
            .map_err(|_| WalletError::InvalidAddress("zu address encoding failed"))
    }

    /// Structured unified address (orchard + PQ receivers) for diversifier `index`.
    pub fn zu_unified(&self, network: Network, index: u32) -> Result<UnifiedAddress, WalletError> {
        self.keys
            .unified_address(network, index)
            .map_err(crypto_err)
    }

    /// Transparent address (`tu...`/`tut...`).
    pub fn tu_address(&self, network: Network) -> Result<String, WalletError> {
        let ta: TransparentAddress = self.keys.transparent_address(network);
        ta.encode(network)
            .map_err(|_| WalletError::InvalidAddress("tu address encoding failed"))
    }

    /// Diversifier `d` and `pk_d` for index (for scanning own incoming notes).
    pub fn diversifier_and_pk_d(&self, index: u32) -> ([u8; 11], [u8; 32]) {
        let d = derive_diversifier(self.keys.viewing.ivk, index);
        let pk_d = compute_pk_d(self.keys.viewing.ivk, &d);
        (d, pk_d)
    }

    /// Viewing-only handle (no `ask`/`qsk`).
    pub fn viewing_handle(&self) -> ViewingHandle {
        ViewingHandle {
            path: self.path,
            material: self.keys.decryption_material(),
            ivk: self.keys.viewing.ivk,
            ak: self.ak_bytes(),
            x25519_pk: self.keys.viewing.x25519_pk,
            qk: self.keys.viewing.qk,
            mlkem_ek_kemeleon: self.keys.viewing.mlkem_ek_kemeleon,
        }
    }
}

pub(crate) fn crypto_err(e: lec_crypto::CryptoError) -> WalletError {
    match e {
        lec_crypto::CryptoError::DecryptionFailed
        | lec_crypto::CryptoError::AeadFailure
        | lec_crypto::CryptoError::KemFailure
        | lec_crypto::CryptoError::InvalidEphemeralKey => WalletError::DecryptionFailed,
        lec_crypto::CryptoError::InvalidEncoding(s) => WalletError::Crypto(s),
        lec_crypto::CryptoError::InvalidPoint => WalletError::Crypto("invalid curve point"),
        lec_crypto::CryptoError::InvalidScalar => WalletError::Crypto("invalid scalar"),
        lec_crypto::CryptoError::KemeleonInvalid(s) => WalletError::Crypto(s),
        lec_crypto::CryptoError::InvalidRecipient(s) => WalletError::Crypto(s),
        lec_crypto::CryptoError::InvalidKeyMaterial(s) => WalletError::Crypto(s),
    }
}
