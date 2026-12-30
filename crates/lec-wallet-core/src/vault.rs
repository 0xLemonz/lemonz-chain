//! `WebAuthn PRF` multi-wrap `DEK` vault (Blueprint §8.2.2).
//!
//! * Random 32-byte `DEK` encrypts the vault body (XChaCha20-Poly1305, AAD bound to the
//!   vault id/version).
//! * Every `WrapSlot` wraps the same DEK with its own KEK:
//!   * **Password** — Argon2id `m = 64 MiB, t = 3, p = 1`, 32-byte salt;
//!   * **Recovery** — BIP-39 24 words → seed → HKDF-SHA256 (domain separated);
//!   * **WebAuthn PRF** — WebAuthn L3 `prf` output → HKDF-SHA256, AAD bound to
//!     `SHA-256(credentialId) || vault_id || slot_id` (credentialId-bound);
//!   * **Hardware** (reserved, externally wrapped).
//! * Minimum policy: at least two wraps including **Recovery** plus Password or
//!   WebAuthn PRF (`policy_ok`). A single password wrap is allowed during
//!   1-tap onboarding while backup is deferred, but `policy_ok` fails until the second
//!   wrap exists.
//! * Performs constant-time tag verification via XChaCha20-Poly1305 (AEAD). Secrets
//!   are held in `Zeroizing` and never logged.

use crate::error::WalletError;
use crate::mnemonic::{mnemonic_seed, mnemonic_to_entropy};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use core::fmt;
use hkdf::Hkdf;
use lec_primitives::hash;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

/// Vault file magic.
pub const VAULT_MAGIC: &[u8; 4] = b"LECV";
/// Vault format version.
pub const VAULT_VERSION: u16 = 1;
/// Argon2id memory cost: 64 MiB (`m = 65,536 KiB`).
pub const ARGON2_M_COST_KIB: u32 = 65_536;
/// Argon2id iterations.
pub const ARGON2_T_COST: u32 = 3;
/// Argon2id parallelism.
pub const ARGON2_P_COST: u32 = 1;
/// Lower/upper bounds accepted for stored Argon2id parameters (`#541`).
/// A vault file cannot downgrade the password wrap to a weak KDF (e.g. `m=0`) nor
/// demand an absurd memory cost that would OOM the device (DoS).
pub const ARGON2_M_MIN_KIB: u32 = 65_536;
pub const ARGON2_M_MAX_KIB: u32 = 262_144;
pub const ARGON2_T_MIN: u32 = 3;
pub const ARGON2_T_MAX: u32 = 10;
pub const ARGON2_P_MIN: u32 = 1;
pub const ARGON2_P_MAX: u32 = 4;
/// Wrap domain for AAD.
pub const D_WRAP: &str = "LEC-v1-vault-wrap";
/// Body domain for AAD.
pub const D_BODY: &str = "LEC-v1-vault-body";
/// Recovery KEK info.
pub const INFO_RECOVERY: &[u8] = b"LEC-v1-vault-recovery-kek";
/// WebAuthn PRF KEK info.
pub const INFO_PRF: &[u8] = b"LEC-v1-vault-prf-kek";

/// Kind of wrap slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WrapType {
    /// Password + Argon2id.
    Password,
    /// BIP-39 24-word recovery phrase.
    Recovery,
    /// WebAuthn Level 3 PRF (`eval` with a fixed salt).
    WebAuthnPrf,
    /// Reserved hardware-backed wrap.
    Hardware,
}

impl WrapType {
    pub const fn code(self) -> u8 {
        match self {
            WrapType::Password => 1,
            WrapType::Recovery => 2,
            WrapType::WebAuthnPrf => 3,
            WrapType::Hardware => 4,
        }
    }

    pub const fn from_code(c: u8) -> Option<Self> {
        match c {
            1 => Some(WrapType::Password),
            2 => Some(WrapType::Recovery),
            3 => Some(WrapType::WebAuthnPrf),
            4 => Some(WrapType::Hardware),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            WrapType::Password => "password",
            WrapType::Recovery => "recovery",
            WrapType::WebAuthnPrf => "webauthn-prf",
            WrapType::Hardware => "hardware",
        }
    }
}

/// One wrap slot: wraps the DEK with a KEK derived from its factor.
#[derive(Clone)]
pub struct WrapSlot {
    pub slot_id: u16,
    pub slot_type: WrapType,
    /// Argon2id memory cost in KiB (0 for non-password wraps).
    pub kdf_m_cost: u32,
    /// Argon2id iterations (0 for non-password wraps).
    pub kdf_t_cost: u32,
    /// Argon2id parallelism (0 for non-password wraps).
    pub kdf_p_cost: u32,
    pub salt: [u8; 32],
    /// `SHA-256(credentialId)` for WebAuthn PRF slots (credentialId-bound).
    pub credential_id_hash: Option<[u8; 32]>,
    pub nonce: [u8; 24],
    /// Domain-bound AAD stored with the slot.
    pub aad: Vec<u8>,
    /// XChaCha20-Poly1305 ciphertext of the 32-byte DEK.
    pub wrapped_dek: [u8; 32],
    /// XChaCha20-Poly1305 tag.
    pub tag: [u8; 16],
}

impl fmt::Debug for WrapSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrapSlot")
            .field("slot_id", &self.slot_id)
            .field("slot_type", &self.slot_type.label())
            .field("credential_bound", &self.credential_id_hash.is_some())
            .finish()
    }
}

/// Vault file: header + wrap slots + encrypted body.
#[derive(Clone)]
pub struct VaultFile {
    pub version: u16,
    pub vault_id: [u8; 16],
    pub created_at: u64,
    pub wraps: Vec<WrapSlot>,
    pub body_nonce: [u8; 24],
    /// XChaCha20-Poly1305 ciphertext with the 16-byte tag appended.
    pub body_ciphertext: Vec<u8>,
}

impl fmt::Debug for VaultFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultFile")
            .field("version", &self.version)
            .field("created_at", &self.created_at)
            .field("wraps", &self.wraps)
            .field("body_len", &self.body_ciphertext.len())
            .finish()
    }
}

fn random_bytes(out: &mut [u8]) -> Result<(), WalletError> {
    getrandom::getrandom(out).map_err(|_| WalletError::Crypto("E-0304: OS RNG unavailable"))
}

fn wrap_aad(
    vault_id: &[u8; 16],
    slot_id: u16,
    slot_type: WrapType,
    cred: &Option<[u8; 32]>,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(4 + 32 + 16 + 2 + 1 + 32);
    aad.extend_from_slice(D_WRAP.as_bytes());
    aad.extend_from_slice(&hash::domain_hash(D_WRAP, &[vault_id]));
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(&slot_id.to_le_bytes());
    aad.push(slot_type.code());
    if let Some(c) = cred {
        aad.extend_from_slice(c);
    }
    aad
}

fn body_aad(vault_id: &[u8; 16], version: u16) -> Vec<u8> {
    let mut aad = Vec::with_capacity(16 + 16 + 2);
    aad.extend_from_slice(D_BODY.as_bytes());
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(&version.to_le_bytes());
    aad
}

fn argon2id_params_valid(m: u32, t: u32, p: u32) -> bool {
    (ARGON2_M_MIN_KIB..=ARGON2_M_MAX_KIB).contains(&m)
        && (ARGON2_T_MIN..=ARGON2_T_MAX).contains(&t)
        && (ARGON2_P_MIN..=ARGON2_P_MAX).contains(&p)
}

fn argon2id_kek_with_params(
    password: &[u8],
    salt: &[u8; 32],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    if !argon2id_params_valid(m_cost, t_cost, p_cost) {
        return Err(WalletError::VaultAuthFailed);
    }
    let params = Params::new(m_cost, t_cost, p_cost, Some(32))
        .map_err(|_| WalletError::VaultAuthFailed)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password, salt, kek.as_mut())
        .map_err(|_| WalletError::VaultAuthFailed)?;
    Ok(kek)
}

fn argon2id_kek(password: &[u8], salt: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    argon2id_kek_with_params(
        password,
        salt,
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
    )
}

fn hkdf_kek(salt: &[u8; 32], ikm: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut kek = Zeroizing::new([0u8; 32]);
    hk.expand(info, kek.as_mut())
        .map_err(|_| WalletError::VaultAuthFailed)?;
    Ok(kek)
}

fn recovery_kek(phrase: &str, salt: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    let mut seed =
        Zeroizing::new(mnemonic_seed(phrase, "").map_err(|_| WalletError::VaultAuthFailed)?);
    let kek = hkdf_kek(salt, seed.as_ref(), INFO_RECOVERY)?;
    seed.zeroize();
    Ok(kek)
}

fn prf_kek(
    prf_out: &[u8; 32],
    cred_hash: &[u8; 32],
    salt: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(prf_out);
    ikm[32..].copy_from_slice(cred_hash);
    hkdf_kek(salt, ikm.as_ref(), INFO_PRF)
}

fn encrypt_with_kek(
    kek: &[u8; 32],
    nonce: &[u8; 24],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, WalletError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(kek));
    cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| WalletError::VaultAuthFailed)
}

fn decrypt_with_kek(
    kek: &[u8; 32],
    nonce: &[u8; 24],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, WalletError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(kek));
    let pt = cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| WalletError::VaultAuthFailed)?;
    // `Zeroizing<Vec<u8>>` wipes the decrypted DEK/body on drop (fixes the heap copy leak
    // at vault.rs:413-419 reported in `#541`).
    Ok(Zeroizing::new(pt))
}

impl VaultFile {
    /// Create an empty vault (random 16-byte vault id).
    pub fn new(created_at: u64) -> Result<Self, WalletError> {
        let mut vault_id = [0u8; 16];
        random_bytes(&mut vault_id)?;
        Ok(VaultFile {
            version: VAULT_VERSION,
            vault_id,
            created_at,
            wraps: Vec::new(),
            body_nonce: [0u8; 24],
            body_ciphertext: Vec::new(),
        })
    }

    fn next_slot_id(&self) -> Result<u16, WalletError> {
        match self.wraps.iter().map(|w| w.slot_id).max() {
            Some(m) => m
                .checked_add(1)
                .ok_or(WalletError::VaultPolicy("wrap slot id exhausted")),
            None => Ok(1),
        }
    }

    fn push_wrap(
        &mut self,
        slot_type: WrapType,
        kek: &[u8; 32],
        dek: &[u8; 32],
        salt: [u8; 32],
        credential_id_hash: Option<[u8; 32]>,
        kdf: (u32, u32, u32),
    ) -> Result<u16, WalletError> {
        let slot_id = self.next_slot_id()?;
        let mut nonce = [0u8; 24];
        random_bytes(&mut nonce)?;
        let aad = wrap_aad(&self.vault_id, slot_id, slot_type, &credential_id_hash);
        let ct = encrypt_with_kek(kek, &nonce, dek, &aad)?;
        if ct.len() != 48 {
            return Err(WalletError::VaultAuthFailed);
        }
        let mut wrapped_dek = [0u8; 32];
        wrapped_dek.copy_from_slice(&ct[..32]);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&ct[32..]);
        self.wraps.push(WrapSlot {
            slot_id,
            slot_type,
            kdf_m_cost: kdf.0,
            kdf_t_cost: kdf.1,
            kdf_p_cost: kdf.2,
            salt,
            credential_id_hash,
            nonce,
            aad,
            wrapped_dek,
            tag,
        });
        Ok(slot_id)
    }

    /// Add a **Password** wrap (Argon2id `m=64MiB, t=3, p=1`).
    pub fn add_password_wrap(
        &mut self,
        dek: &[u8; 32],
        password: &str,
    ) -> Result<u16, WalletError> {
        if password.is_empty() {
            return Err(WalletError::VaultPolicy("password must not be empty"));
        }
        let mut salt = [0u8; 32];
        random_bytes(&mut salt)?;
        let kek = argon2id_kek(password.as_bytes(), &salt)?;
        self.push_wrap(
            WrapType::Password,
            &kek,
            dek,
            salt,
            None,
            (ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST),
        )
    }

    /// Add a **Recovery** wrap from a BIP-39 24-word phrase (checksum verified).
    pub fn add_recovery_wrap(&mut self, dek: &[u8; 32], phrase: &str) -> Result<u16, WalletError> {
        let words = phrase.split_whitespace().count();
        if words != 24 {
            return Err(WalletError::VaultPolicy("recovery phrase must be 24 words"));
        }
        let _ = mnemonic_to_entropy(phrase).map_err(|_| {
            WalletError::VaultPolicy("recovery phrase is not a valid BIP-39 mnemonic")
        })?;
        let mut salt = [0u8; 32];
        random_bytes(&mut salt)?;
        let kek = recovery_kek(phrase, &salt)?;
        self.push_wrap(WrapType::Recovery, &kek, dek, salt, None, (0, 0, 0))
    }

    /// Add a **WebAuthn PRF** wrap bound to `credential_id` (AAD includes
    /// `SHA-256(credentialId) || vault_id || slot_id`).
    pub fn add_webauthn_prf_wrap(
        &mut self,
        dek: &[u8; 32],
        prf_out: &[u8; 32],
        credential_id: &[u8],
    ) -> Result<u16, WalletError> {
        if credential_id.is_empty() {
            return Err(WalletError::PrfUnsupported);
        }
        let cred_hash = hash::domain_hash("LEC-v1-credential-id", &[credential_id]);
        let mut salt = [0u8; 32];
        random_bytes(&mut salt)?;
        let kek = prf_kek(prf_out, &cred_hash, &salt)?;
        self.push_wrap(
            WrapType::WebAuthnPrf,
            &kek,
            dek,
            salt,
            Some(cred_hash),
            (0, 0, 0),
        )
    }

    /// Encrypt the vault body with the DEK.
    pub fn seal_body(&mut self, dek: &[u8; 32], plaintext: &[u8]) -> Result<(), WalletError> {
        let mut nonce = [0u8; 24];
        random_bytes(&mut nonce)?;
        let aad = body_aad(&self.vault_id, self.version);
        let ct = encrypt_with_kek(dek, &nonce, plaintext, &aad)?;
        self.body_nonce = nonce;
        self.body_ciphertext = ct;
        Ok(())
    }

    /// Decrypt the vault body with the DEK recovered from a wrap.
    pub fn decrypt_body(&self, dek: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, WalletError> {
        if self.body_ciphertext.len() < 16 {
            return Err(WalletError::VaultAuthFailed);
        }
        let aad = body_aad(&self.vault_id, self.version);
        decrypt_with_kek(dek, &self.body_nonce, &self.body_ciphertext, &aad)
    }

    fn open_slot(&self, slot_id: u16, kek: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, WalletError> {
        let slot = self
            .wraps
            .iter()
            .find(|w| w.slot_id == slot_id)
            .ok_or(WalletError::VaultAuthFailed)?;
        let mut ct = [0u8; 48];
        ct[..32].copy_from_slice(&slot.wrapped_dek);
        ct[32..].copy_from_slice(&slot.tag);
        let aad = wrap_aad(
            &self.vault_id,
            slot.slot_id,
            slot.slot_type,
            &slot.credential_id_hash,
        );
        if aad != slot.aad {
            return Err(WalletError::VaultAuthFailed);
        }
        let pt = decrypt_with_kek(kek, &slot.nonce, &ct, &aad)?;
        if pt.len() != 32 {
            return Err(WalletError::VaultAuthFailed);
        }
        let mut dek = Zeroizing::new([0u8; 32]);
        dek.copy_from_slice(&pt);
        Ok(dek)
    }

    fn first_slot_of(&self, ty: WrapType) -> Option<&WrapSlot> {
        self.wraps.iter().find(|w| w.slot_type == ty)
    }

    /// Unlock with a password (tries the first Password wrap) using the parameters
    /// stored in that slot (validated by `from_bytes`; never hard-coded).
    pub fn open_with_password(&self, password: &str) -> Result<Zeroizing<[u8; 32]>, WalletError> {
        let slot = self
            .first_slot_of(WrapType::Password)
            .ok_or(WalletError::VaultAuthFailed)?;
        let kek = argon2id_kek_with_params(
            password.as_bytes(),
            &slot.salt,
            slot.kdf_m_cost,
            slot.kdf_t_cost,
            slot.kdf_p_cost,
        )?;
        self.open_slot(slot.slot_id, &kek)
    }

    /// Unlock with a BIP-39 24-word recovery phrase.
    pub fn open_with_recovery(&self, phrase: &str) -> Result<Zeroizing<[u8; 32]>, WalletError> {
        let slot = self
            .first_slot_of(WrapType::Recovery)
            .ok_or(WalletError::VaultAuthFailed)?;
        let kek = recovery_kek(phrase, &slot.salt)?;
        self.open_slot(slot.slot_id, &kek)
    }

    /// Unlock with a WebAuthn PRF output + credential id (credentialId-bound).
    pub fn open_with_prf(
        &self,
        prf_out: &[u8; 32],
        credential_id: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, WalletError> {
        let cred_hash = hash::domain_hash("LEC-v1-credential-id", &[credential_id]);
        let slot = self
            .wraps
            .iter()
            .find(|w| {
                w.slot_type == WrapType::WebAuthnPrf && w.credential_id_hash == Some(cred_hash)
            })
            .ok_or(WalletError::PrfUnsupported)?;
        let kek = prf_kek(prf_out, &cred_hash, &slot.salt)?;
        self.open_slot(slot.slot_id, &kek)
    }

    /// Whether a recovery wrap exists.
    pub fn has_recovery(&self) -> bool {
        self.wraps.iter().any(|w| w.slot_type == WrapType::Recovery)
    }

    /// Wrap types present in slot order (for UI / policy display).
    pub fn wrap_types(&self) -> Vec<WrapType> {
        self.wraps.iter().map(|w| w.slot_type).collect()
    }

    /// Backup completeness: at least two wraps including Recovery plus Password or PRF.
    pub fn policy_ok(&self) -> Result<(), WalletError> {
        let mut ids = std::collections::HashSet::new();
        for w in &self.wraps {
            if !ids.insert(w.slot_id) {
                return Err(WalletError::VaultPolicy("duplicate wrap slot id"));
            }
        }
        if self.wraps.len() < 2 {
            return Err(WalletError::VaultPolicy(
                "backup incomplete: add a second wrap (e.g. recovery phrase)",
            ));
        }
        let has_recovery = self.has_recovery();
        let has_password = self.first_slot_of(WrapType::Password).is_some();
        let has_prf = self.first_slot_of(WrapType::WebAuthnPrf).is_some();
        if !(has_recovery && (has_password || has_prf)) {
            return Err(WalletError::VaultPolicy(
                "vault needs Recovery + (Password or WebAuthn PRF) wraps",
            ));
        }
        Ok(())
    }

    /// Canonical binary encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(VAULT_MAGIC);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.vault_id);
        out.extend_from_slice(&self.created_at.to_le_bytes());
        out.extend_from_slice(&(self.wraps.len() as u16).to_le_bytes());
        for w in &self.wraps {
            out.extend_from_slice(&w.slot_id.to_le_bytes());
            out.push(w.slot_type.code());
            out.extend_from_slice(&w.kdf_m_cost.to_le_bytes());
            out.extend_from_slice(&w.kdf_t_cost.to_le_bytes());
            out.extend_from_slice(&w.kdf_p_cost.to_le_bytes());
            out.extend_from_slice(&w.salt);
            match &w.credential_id_hash {
                Some(c) => {
                    out.push(1);
                    out.extend_from_slice(c);
                }
                None => out.push(0),
            }
            out.extend_from_slice(&w.nonce);
            out.extend_from_slice(&(w.aad.len() as u16).to_le_bytes());
            out.extend_from_slice(&w.aad);
            out.extend_from_slice(&w.wrapped_dek);
            out.extend_from_slice(&w.tag);
        }
        out.extend_from_slice(&self.body_nonce);
        out.extend_from_slice(&(self.body_ciphertext.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.body_ciphertext);
        out
    }

    /// Strict decode (trailing bytes / unknown versions rejected).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WalletError> {
        let mut p = 0usize;
        let take = |p: &mut usize, n: usize| -> Result<&[u8], WalletError> {
            let end = p
                .checked_add(n)
                .ok_or(WalletError::Codec("vault file length overflow"))?;
            if end > bytes.len() {
                return Err(WalletError::Codec("truncated vault file"));
            }
            let s = &bytes[*p..end];
            *p = end;
            Ok(s)
        };
        if take(&mut p, 4)? != VAULT_MAGIC {
            return Err(WalletError::Codec("bad vault magic"));
        }
        let version = u16::from_le_bytes(take(&mut p, 2)?.try_into().unwrap());
        if version != VAULT_VERSION {
            return Err(WalletError::Codec("unsupported vault version"));
        }
        let vault_id: [u8; 16] = take(&mut p, 16)?.try_into().unwrap();
        let created_at = u64::from_le_bytes(take(&mut p, 8)?.try_into().unwrap());
        let wrap_count = u16::from_le_bytes(take(&mut p, 2)?.try_into().unwrap()) as usize;
        if wrap_count > 32 {
            return Err(WalletError::Codec("too many wrap slots"));
        }
        let mut wraps = Vec::with_capacity(wrap_count);
        let mut seen_slot_ids = std::collections::HashSet::with_capacity(wrap_count);
        for _ in 0..wrap_count {
            let slot_id = u16::from_le_bytes(take(&mut p, 2)?.try_into().unwrap());
            if !seen_slot_ids.insert(slot_id) {
                return Err(WalletError::Codec("duplicate wrap slot id"));
            }
            let slot_type = WrapType::from_code(take(&mut p, 1)?[0])
                .ok_or(WalletError::Codec("unknown wrap type"))?;
            let kdf_m_cost = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap());
            let kdf_t_cost = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap());
            let kdf_p_cost = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap());
            match slot_type {
                WrapType::Password => {
                    if !argon2id_params_valid(kdf_m_cost, kdf_t_cost, kdf_p_cost) {
                        return Err(WalletError::Codec(
                            "Argon2id parameters out of accepted range",
                        ));
                    }
                }
                _ => {
                    if (kdf_m_cost, kdf_t_cost, kdf_p_cost) != (0, 0, 0) {
                        return Err(WalletError::Codec(
                            "non-password wrap has non-zero KDF parameters",
                        ));
                    }
                }
            }
            let salt: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
            let has_cred = take(&mut p, 1)?[0];
            if has_cred > 1 {
                return Err(WalletError::Codec("non-canonical credential flag"));
            }
            let credential_id_hash = if has_cred == 1 {
                Some(take(&mut p, 32)?.try_into().unwrap())
            } else {
                None
            };
            match (slot_type, credential_id_hash.is_some()) {
                (WrapType::WebAuthnPrf, false) => {
                    return Err(WalletError::Codec(
                        "WebAuthn PRF wrap requires credential_id_hash",
                    ));
                }
                (t, true) if t != WrapType::WebAuthnPrf => {
                    return Err(WalletError::Codec(
                        "credential_id_hash is only valid on WebAuthn PRF wraps",
                    ));
                }
                _ => {}
            }
            let nonce: [u8; 24] = take(&mut p, 24)?.try_into().unwrap();
            let aad_len = u16::from_le_bytes(take(&mut p, 2)?.try_into().unwrap()) as usize;
            if aad_len > 256 {
                return Err(WalletError::Codec("vault wrap AAD too long"));
            }
            let aad = take(&mut p, aad_len)?.to_vec();
            let wrapped_dek: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
            let tag: [u8; 16] = take(&mut p, 16)?.try_into().unwrap();
            wraps.push(WrapSlot {
                slot_id,
                slot_type,
                kdf_m_cost,
                kdf_t_cost,
                kdf_p_cost,
                salt,
                credential_id_hash,
                nonce,
                aad,
                wrapped_dek,
                tag,
            });
        }
        let body_nonce: [u8; 24] = take(&mut p, 24)?.try_into().unwrap();
        let body_len = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap()) as usize;
        if body_len > 64 * 1024 * 1024 {
            return Err(WalletError::Codec("vault body too large"));
        }
        let body_ciphertext = take(&mut p, body_len)?.to_vec();
        if p != bytes.len() {
            return Err(WalletError::Codec("trailing bytes after vault file"));
        }
        Ok(VaultFile {
            version,
            vault_id,
            created_at,
            wraps,
            body_nonce,
            body_ciphertext,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mnemonic::entropy_to_mnemonic;

    fn sample_vault() -> (VaultFile, [u8; 32], String) {
        let dek = [0x4Du8; 32];
        let phrase = entropy_to_mnemonic(&[0x77u8; 32]).unwrap();
        let mut v = VaultFile::new(1_767_000_000).unwrap();
        v.add_password_wrap(&dek, "pw-test").unwrap();
        v.add_recovery_wrap(&dek, &phrase).unwrap();
        (v, dek, phrase)
    }

    #[test]
    fn vault_open_with_password_uses_stored_kdf_params() {
        // A valid non-default Argon2id profile must be honored from the slot itself.
        let dek = [0x5Au8; 32];
        let mut salt = [0u8; 32];
        salt[0] = 7;
        let kek = argon2id_kek_with_params(b"pw-stored-params", &salt, 65_536, 4, 2).unwrap();
        let mut vault = VaultFile::new(42).unwrap();
        let slot_id = vault
            .push_wrap(WrapType::Password, &kek, &dek, salt, None, (65_536, 4, 2))
            .unwrap();
        assert_eq!(slot_id, 1);
        let restored = VaultFile::from_bytes(&vault.to_bytes()).unwrap();
        assert_eq!(restored.wraps[0].kdf_m_cost, 65_536);
        assert_eq!(restored.wraps[0].kdf_t_cost, 4);
        assert_eq!(restored.wraps[0].kdf_p_cost, 2);
        assert_eq!(
            *restored.open_with_password("pw-stored-params").unwrap(),
            dek
        );
        assert_eq!(
            restored.open_with_password("wrong").unwrap_err().code(),
            "E-0701"
        );
    }

    #[test]
    fn vault_from_bytes_rejects_out_of_range_argon2_params() {
        let (vault, _, _) = sample_vault();
        // Weak KDF (m=0/1024, t=0, p=0) or OOM-inducing m=u32::MAX must be rejected.
        for (m, t, p) in [
            (0u32, 0u32, 0u32),
            (1_024, 3, 1),
            (262_145, 3, 1),
            (u32::MAX, 3, 1),
            (65_536, 2, 1),
            (65_536, 11, 1),
            (65_536, 3, 0),
            (65_536, 3, 5),
        ] {
            let mut bad = vault.clone();
            bad.wraps[0].kdf_m_cost = m;
            bad.wraps[0].kdf_t_cost = t;
            bad.wraps[0].kdf_p_cost = p;
            assert!(
                matches!(VaultFile::from_bytes(&bad.to_bytes()), Err(WalletError::Codec(_))),
                "Argon2 params ({m},{t},{p}) must be rejected"
            );
        }
        // Non-password wraps must carry (0,0,0).
        let mut bad = vault.clone();
        bad.wraps[1].kdf_m_cost = 65_536;
        assert!(matches!(
            VaultFile::from_bytes(&bad.to_bytes()),
            Err(WalletError::Codec(_))
        ));
    }

    #[test]
    fn vault_from_bytes_rejects_duplicate_slot_ids() {
        let (mut vault, _, _) = sample_vault();
        let dup = vault.wraps[0].slot_id;
        vault.wraps[1].slot_id = dup;
        assert!(matches!(
            VaultFile::from_bytes(&vault.to_bytes()),
            Err(WalletError::Codec("duplicate wrap slot id"))
        ));
    }

    #[test]
    fn vault_from_bytes_rejects_prf_without_cred_hash() {
        let (mut vault, dek, _) = sample_vault();
        vault
            .add_webauthn_prf_wrap(&dek, &[0x99u8; 32], b"cred-1")
            .unwrap();
        vault.wraps[2].credential_id_hash = None;
        assert!(matches!(
            VaultFile::from_bytes(&vault.to_bytes()),
            Err(WalletError::Codec(_))
        ));
        // Conversely, a non-PRF wrap carrying credential_id_hash is non-canonical.
        let (mut vault2, _, _) = sample_vault();
        vault2.wraps[0].credential_id_hash = Some([0x11u8; 32]);
        assert!(matches!(
            VaultFile::from_bytes(&vault2.to_bytes()),
            Err(WalletError::Codec(_))
        ));
    }

    #[test]
    fn vault_next_slot_id_overflow_errors() {
        let (mut vault, dek, _) = sample_vault();
        vault.wraps[0].slot_id = u16::MAX;
        let err = vault.add_password_wrap(&dek, "another").unwrap_err();
        assert_eq!(err.code(), "E-0702");
        // No wrap with a duplicate id was pushed.
        assert_eq!(vault.wraps.len(), 2);
        // Explicit next_slot_id path.
        assert_eq!(vault.next_slot_id().unwrap_err().code(), "E-0702");
    }

    #[test]
    fn vault_decrypt_with_kek_returns_zeroizing_buffer() {
        // Type-level assertion: decrypt output is `Zeroizing<Vec<u8>>` (wiped on drop).
        let kek = [7u8; 32];
        let nonce = [3u8; 24];
        let ct = encrypt_with_kek(&kek, &nonce, b"secret-material", b"aad").unwrap();
        let pt: Zeroizing<Vec<u8>> = decrypt_with_kek(&kek, &nonce, &ct, b"aad").unwrap();
        assert_eq!(&pt[..], b"secret-material");
    }

    #[test]
    fn vault_open_with_recovery_rejects_short_phrase() {
        let (vault, _, phrase) = sample_vault();
        assert!(vault.open_with_recovery(&phrase).is_ok());
        let short = phrase.split_whitespace().take(12).collect::<Vec<_>>().join(" ");
        assert!(vault.open_with_recovery(&short).is_err());
    }
}
