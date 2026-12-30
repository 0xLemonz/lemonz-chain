//! **X-Wing** (`ML-KEM-768 + X25519`) hybrid note encryption for Cloud-LEC (`L-12`,
//! `#520/#521`, `#530`, `#533`, `#535`).
//!
//! * KEM: RFC-draft X-Wing via the `x-wing` crate (`pk 1,216 B`, `ct 1,120 B`, `ss 32 B`).
//!   Decapsulation uses the **non-contributory-rejecting** variant (`DecapsulationKeyRejectNonContrib`),
//!   so a low-order X25519 ciphertext component is rejected (`Err(DecryptionFailed)`).
//! * Per-output note encryption: **one independent X-Wing ciphertext per output note**
//!   (`1 X-Wing ct / note`). There is no shared `ss` between recipient and change notes and
//!   no `HKDF(ss, output_idx)` reuse.
//! * Key schedule (Bob `#535` lock):
//!   `PRK = HKDF-Extract(salt = "lec-note-v1-salt", ikm = ss)`,
//!   `key = HKDF-Expand(PRK, "lec-note-v1-key", 32)`,
//!   `nonce = HKDF-Expand(PRK, "lec-note-v1-nonce", 24)`,
//!   `view_tag = HKDF-Expand(PRK, "lec-note-v1-view-tag", 1)[0]`.
//! * AEAD: XChaCha20-Poly1305 over the 168-byte [`NotePlaintext`] (+16 B tag = **184 B**).
//!   `enc_ct = xwing_ct || aead_ct` = `1,120 + 184 = 1,304 B`.
//! * Anti-transplant AAD (`#533/#535`):
//!   `SHA256("lec-note-aad-v1" || circuit_version_le2 || anchor || ext_data_hash || nf ||
//!   cmx || cv || rk || view_tag || xwing_ct)`.
//! * `epk` (32 B) is the X25519 component of the X-Wing ciphertext (`xwing_ct[1088..1120]`).
//! * `out_ct` (64 B) reuses the sender-recovery AEAD under `ovk` (tag 16 || ct 48).
//!
//! All secrets (`ss`, `key`, `nonce`) are `Zeroizing`.

use crate::encryption::{encrypt_out_ciphertext, NoteContext};
use crate::error::CryptoError;
use crate::note::{compute_cm, NotePlaintext, NOTE_PLAINTEXT_BYTES};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use ml_kem::array::ArrayN;
use pasta_curves::Fp;
use rand_core06::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

/// X-Wing encapsulation (public) key size: `ML-KEM-768 ek (1,184) || X25519 pk (32)`.
pub const XWING_PK_BYTES: usize = 1_216;
/// X-Wing ciphertext size: `ML-KEM-768 ct (1,088) || X25519 ct (32)`.
pub const XWING_CT_BYTES: usize = 1_120;
/// X-Wing decapsulation key (32-byte seed).
pub const XWING_SK_BYTES: usize = 32;
/// XChaCha20-Poly1305 ciphertext of a 168-byte note plaintext (16-byte tag).
pub const CLOUD_AEAD_NOTE_BYTES: usize = NOTE_PLAINTEXT_BYTES + 16; // 184
/// `enc_ct = xwing_ct (1,120) || aead (184)`.
pub const CLOUD_ENC_CT_BYTES: usize = XWING_CT_BYTES + CLOUD_AEAD_NOTE_BYTES; // 1,304
/// Sender recovery ciphertext (`out_ct`).
pub const CLOUD_OUT_CT_BYTES: usize = 64;
/// View tag size (1 byte, locked `#523`).
pub const CLOUD_VIEW_TAG_BYTES: usize = 1;

const _: () = assert!(CLOUD_ENC_CT_BYTES == 1_304);
const _: () = assert!(CLOUD_AEAD_NOTE_BYTES == 184);

/// Context bound into the note AEAD AAD (anti-transplant, Bob `#535`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudNoteAad {
    pub circuit_version: u16,
    pub anchor: [u8; 32],
    pub ext_data_hash: [u8; 32],
    pub nf: [u8; 32],
    pub cmx: [u8; 32],
    pub cv: [u8; 32],
    pub rk: [u8; 32],
}

/// Cloud-LEC encrypted note (fields of the 1,529-byte `ACTION_V1` encryption tail).
#[derive(Clone, PartialEq, Eq)]
pub struct CloudEncryptedNote {
    /// X25519 component of the X-Wing ciphertext (`xwing_ct[1088..1120]`).
    pub epk: [u8; 32],
    pub view_tag: u8,
    /// `xwing_ct (1,120) || aead_ct (184)` = 1,304 B.
    pub enc_ct: [u8; CLOUD_ENC_CT_BYTES],
    pub out_ct: [u8; CLOUD_OUT_CT_BYTES],
}

impl std::fmt::Debug for CloudEncryptedNote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudEncryptedNote")
            .field("epk", &self.epk)
            .field("view_tag", &self.view_tag)
            .field("enc_ct_len", &self.enc_ct.len())
            .field("out_ct", &"<opaque>")
            .finish()
    }
}

/// Derive an X-Wing keypair from a 32-byte seed → `(sk, pk)`.
pub fn xwing_keypair_from_seed(
    seed: &[u8; XWING_SK_BYTES],
) -> ([u8; XWING_SK_BYTES], [u8; XWING_PK_BYTES]) {
    use x_wing::{DecapsulationKey, Decapsulator as _, KeyExport as _};
    let dk = DecapsulationKey::from(*seed);
    let ek = dk.encapsulation_key();
    let pk_arr = ek.to_bytes();
    let mut pk = [0u8; XWING_PK_BYTES];
    pk.copy_from_slice(pk_arr.as_ref());
    (*seed, pk)
}

/// Generate a fresh random X-Wing keypair from the OS CSPRNG.
pub fn xwing_keypair() -> ([u8; XWING_SK_BYTES], [u8; XWING_PK_BYTES]) {
    use zeroize::Zeroize;
    let mut seed = [0u8; XWING_SK_BYTES];
    OsRng.fill_bytes(&mut seed);
    let kp = xwing_keypair_from_seed(&seed);
    seed.zeroize();
    kp
}

/// X-Wing encapsulation to `pk` → `(ct [1,120], ss [32])` using OS randomness.
pub fn xwing_encaps(
    pk: &[u8; XWING_PK_BYTES],
) -> Result<([u8; XWING_CT_BYTES], [u8; 32]), CryptoError> {
    use x_wing::EncapsulationKey;
    let ek = EncapsulationKey::try_from(&pk[..])
        .map_err(|_| CryptoError::InvalidRecipient("invalid X-Wing encapsulation key"))?;
    let mut randomness = [0u8; 64];
    OsRng.fill_bytes(&mut randomness);
    let rand_arr =
        ArrayN::<u8, 64>::try_from(&randomness[..]).map_err(|_| CryptoError::KemFailure)?;
    let (ct_arr, ss_arr) = ek.encapsulate_deterministic(&rand_arr);
    {
        use zeroize::Zeroize;
        randomness.zeroize();
    }
    let mut ct = [0u8; XWING_CT_BYTES];
    ct.copy_from_slice(ct_arr.as_ref());
    let mut ss = [0u8; 32];
    ss.copy_from_slice(ss_arr.as_ref());
    Ok((ct, ss))
}

/// X-Wing decapsulation with 32-byte seed; rejects non-contributory X25519 components.
pub fn xwing_decaps(
    sk: &[u8; XWING_SK_BYTES],
    ct: &[u8; XWING_CT_BYTES],
) -> Result<[u8; 32], CryptoError> {
    use x_wing::{DecapsulationKeyRejectNonContrib, TryDecapsulate};
    let dk = DecapsulationKeyRejectNonContrib::from(*sk);
    let ct_arr = <x_wing::Ciphertext as TryFrom<&[u8]>>::try_from(&ct[..])
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let ss_arr = dk
        .try_decapsulate(&ct_arr)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let mut ss = [0u8; 32];
    ss.copy_from_slice(ss_arr.as_ref());
    Ok(ss)
}

/// Derive `(key, nonce, view_tag)` from the X-Wing shared secret (`#535` lock).
pub fn derive_cloud_note_keys(ss: &[u8; 32]) -> Zeroizing<([u8; 32], [u8; 24], u8)> {
    let hk = Hkdf::<Sha256>::new(Some(b"lec-note-v1-salt"), ss);
    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = Zeroizing::new([0u8; 24]);
    let mut vt = [0u8; 1];
    hk.expand(b"lec-note-v1-key", &mut key[..])
        .expect("32 bytes");
    hk.expand(b"lec-note-v1-nonce", &mut nonce[..])
        .expect("24 bytes");
    hk.expand(b"lec-note-v1-view-tag", &mut vt).expect("1 byte");
    Zeroizing::new((*key, *nonce, vt[0]))
}

/// Anti-transplant AAD hash: `SHA256("lec-note-aad-v1" || circuit_version_le2 || anchor ||
/// ext_data_hash || nf || cmx || cv || rk || view_tag || xwing_ct)`.
pub fn cloud_note_aad_hash(
    aad: &CloudNoteAad,
    view_tag: u8,
    xwing_ct: &[u8; XWING_CT_BYTES],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"lec-note-aad-v1");
    h.update(aad.circuit_version.to_le_bytes());
    h.update(aad.anchor);
    h.update(aad.ext_data_hash);
    h.update(aad.nf);
    h.update(aad.cmx);
    h.update(aad.cv);
    h.update(aad.rk);
    h.update([view_tag]);
    h.update(xwing_ct);
    let out = h.finalize();
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
}

/// Encrypt `note` to an X-Wing public key with **one independent X-Wing ciphertext**.
///
/// `ovk` is the **sender's** outgoing viewing key for the 64-byte `out_ct` sender recovery.
pub fn encrypt_note_xwing(
    recipient_pk: &[u8; XWING_PK_BYTES],
    note: &NotePlaintext,
    aad: &CloudNoteAad,
    ctx: &NoteContext,
    ovk: &[u8; 32],
) -> Result<CloudEncryptedNote, CryptoError> {
    // SAFETY: fresh X-Wing encapsulation per output note. The AEAD nonce is derived
    // deterministically from the per-note shared secret (`HKDF-SHA256(ss, "lec-note-v1-nonce")`),
    // so a single `xwing_ct`/`ss` must NEVER be reused for two different notes. Each call
    // to `encrypt_note_xwing` performs its own `xwing_encaps` (fresh OS randomness).
    let (xwing_ct, ss) = xwing_encaps(recipient_pk)?;
    let keys = derive_cloud_note_keys(&ss);
    let (key, nonce, view_tag) = (&keys.0, &keys.1, keys.2);
    let aad_hash = cloud_note_aad_hash(aad, view_tag, &xwing_ct);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key[..]));
    let plaintext = note.to_bytes();
    let ct_aead = cipher
        .encrypt(
            XNonce::from_slice(&nonce[..]),
            Payload {
                msg: &plaintext,
                aad: &aad_hash,
            },
        )
        .map_err(|_| CryptoError::AeadFailure)?;
    if ct_aead.len() != CLOUD_AEAD_NOTE_BYTES {
        return Err(CryptoError::AeadFailure);
    }
    let mut enc_ct = [0u8; CLOUD_ENC_CT_BYTES];
    enc_ct[..XWING_CT_BYTES].copy_from_slice(&xwing_ct);
    enc_ct[XWING_CT_BYTES..].copy_from_slice(&ct_aead);
    let mut epk = [0u8; 32];
    epk.copy_from_slice(&xwing_ct[XWING_CT_BYTES - 32..]);
    let out_ct = encrypt_out_ciphertext(ovk, note.value_lem, &note.rseed, &aad.cmx, &epk, ctx)?;
    Ok(CloudEncryptedNote {
        epk,
        view_tag,
        enc_ct,
        out_ct,
    })
}

/// Decrypt a Cloud-LEC X-Wing note. Any tampering (ct, view_tag, AAD field, epk) or a
/// wrong key fails closed with `Err(DecryptionFailed)`.
pub fn decrypt_note_xwing(
    sk: &[u8; XWING_SK_BYTES],
    enc: &CloudEncryptedNote,
    aad: &CloudNoteAad,
    _ctx: &NoteContext,
) -> Result<NotePlaintext, CryptoError> {
    let mut xwing_ct = [0u8; XWING_CT_BYTES];
    xwing_ct.copy_from_slice(&enc.enc_ct[..XWING_CT_BYTES]);
    // Bind the public `epk` field to the X25519 component of the X-Wing ciphertext.
    if enc.epk != xwing_ct[XWING_CT_BYTES - 32..] {
        return Err(CryptoError::DecryptionFailed);
    }
    let ss = xwing_decaps(sk, &xwing_ct)?;
    let keys = derive_cloud_note_keys(&ss);
    let (key, nonce, expected_tag) = (&keys.0, &keys.1, keys.2);
    if enc.view_tag != expected_tag {
        return Err(CryptoError::DecryptionFailed);
    }
    let aad_hash = cloud_note_aad_hash(aad, enc.view_tag, &xwing_ct);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key[..]));
    let mut plaintext = cipher
        .decrypt(
            XNonce::from_slice(&nonce[..]),
            Payload {
                msg: &enc.enc_ct[XWING_CT_BYTES..],
                aad: &aad_hash,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    if plaintext.len() != NOTE_PLAINTEXT_BYTES {
        plaintext.zeroize();
        return Err(CryptoError::DecryptionFailed);
    }
    let note = match NotePlaintext::from_bytes(&plaintext) {
        Ok(n) => n,
        Err(_) => {
            plaintext.zeroize();
            return Err(CryptoError::DecryptionFailed);
        }
    };
    // Zeroize the temporary decrypted buffer (the returned NotePlaintext is the result).
    plaintext.zeroize();
    let cm = compute_cm(&note).map_err(|_| CryptoError::DecryptionFailed)?;
    let cmx_expected: Fp =
        crate::field::fp_from_repr(&aad.cmx).map_err(|_| CryptoError::DecryptionFailed)?;
    if cm != cmx_expected {
        return Err(CryptoError::DecryptionFailed);
    }
    Ok(note)
}
