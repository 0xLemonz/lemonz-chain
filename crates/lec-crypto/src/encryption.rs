//! Hybrid note encryption (Blueprint §3.8, D-09):
//! **X25519 ECDH + ML-KEM-1024 + Kemeleon** with HKDF-SHA3-256 combiner and
//! XChaCha20-Poly1305 AEAD.
//!
//! * `enc_ciphertext` = Kemeleon ML-KEM-1024 ciphertext (1,920 B) || AEAD ciphertext of the
//!   168-byte `NotePlaintext` + 16-byte tag (184 B) = **2,104 B**.
//! * `view_tag` = first byte of `BLAKE3(D_VIEWTAG || ss_ecdh || epk || cmx)` (fast trial
//!   decryption; false positive 1/256).
//! * `out_ciphertext` (64 B) = AEAD tag (16 B) || ciphertext (48 B) of the sender recovery
//!   data (`value_lem || rseed || zeros[8]`) under a key derived from `ovk`.
//! * Decryption failure is never zero/empty: `Observed::Unknown("E-0301")`.

use crate::domains::{
    domain_hash, domain_key, xof, D_HYBRID_KEM, D_NOTE_AAD, D_OUT_AAD, D_OUT_KEY, D_VIEWTAG,
};
use crate::error::{CryptoError, Observed};
use crate::field::{fp_from_repr, fp_from_uniform_bytes, fp_to_repr};
use crate::kem::{
    mlkem_decaps, mlkem_encaps, mlkem_keypair_from_seed, KEMELEON_CT_BYTES, KEMELEON_EK_BYTES,
};
use crate::keys::DecryptionMaterial;
use crate::note::{compute_cm, compute_pk_d, NotePlaintext, NOTE_PLAINTEXT_BYTES};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use lec_primitives::address::PqHybridReceiver;
use lec_primitives::constants::{ENC_CIPHERTEXT_BYTES, OUT_CIPHERTEXT_BYTES};
use pasta_curves::{pallas, Fp, Fq};
use rand_core06::{OsRng, RngCore};
use sha3::Sha3_256;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroize;

/// AEAD ciphertext size for the 168-byte note plaintext.
pub const AEAD_NOTE_CT_BYTES: usize = NOTE_PLAINTEXT_BYTES + 16;
/// AEAD ciphertext size of the 48-byte sender recovery record.
pub const OUT_AEAD_CT_BYTES: usize = 48;
/// 1-byte view tag.
pub const VIEW_TAG_BYTES: usize = 1;

const _: () = assert!(KEMELEON_CT_BYTES + AEAD_NOTE_CT_BYTES == ENC_CIPHERTEXT_BYTES);
const _: () = assert!(16 + OUT_AEAD_CT_BYTES == OUT_CIPHERTEXT_BYTES);

/// Transaction context bound into AEAD associated data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoteContext {
    pub network_id: u8,
    pub consensus_branch: u32,
}

/// Encrypted note payload (the encryption fields of an Action).
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptedNote {
    pub epk_x25519: [u8; 32],
    pub view_tag: u8,
    pub enc_ciphertext: [u8; ENC_CIPHERTEXT_BYTES],
    pub out_ciphertext: [u8; OUT_CIPHERTEXT_BYTES],
}

impl std::fmt::Debug for EncryptedNote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedNote")
            .field("epk_x25519", &self.epk_x25519)
            .field("view_tag", &self.view_tag)
            .field("enc_ciphertext_len", &self.enc_ciphertext.len())
            .field("out_ciphertext", &"<opaque>")
            .finish()
    }
}

/// Sender recovery data decrypted from `out_ciphertext`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SenderRecovery {
    pub value_lem: u64,
    pub rseed: [u8; 32],
}

/// `view_tag = BLAKE3(D_VIEWTAG || ss_ecdh || epk || cmx)[0]`.
pub fn compute_view_tag(ss_ecdh: &[u8; 32], epk: &[u8; 32], cmx: &[u8; 32]) -> u8 {
    domain_hash(D_VIEWTAG, &[ss_ecdh, epk, cmx])[0]
}

/// Derive `(key, nonce)` from the full hybrid shared secret.
pub fn derive_note_keys(
    ss_ecdh: &[u8; 32],
    ss_mlkem: &[u8; 32],
    epk: &[u8; 32],
    pq_ct: &[u8; KEMELEON_CT_BYTES],
) -> ([u8; 32], [u8; 24]) {
    let salt = domain_key(D_HYBRID_KEM);
    let mut ikm = Vec::with_capacity(32 + 32 + 32 + KEMELEON_CT_BYTES);
    ikm.extend_from_slice(ss_ecdh);
    ikm.extend_from_slice(ss_mlkem);
    ikm.extend_from_slice(epk);
    ikm.extend_from_slice(pq_ct);
    let hk = Hkdf::<Sha3_256>::new(Some(&salt), &ikm);
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 24];
    hk.expand(b"note-key", &mut key).expect("32 bytes ok");
    hk.expand(b"note-nonce", &mut nonce).expect("24 bytes ok");
    ikm.zeroize();
    (key, nonce)
}

fn note_aad(ctx: &NoteContext, cmx: &[u8; 32], epk: &[u8; 32]) -> Vec<u8> {
    let dom = domain_key(D_NOTE_AAD);
    let mut aad = Vec::with_capacity(32 + 1 + 4 + 32 + 32);
    aad.extend_from_slice(&dom);
    aad.push(ctx.network_id);
    aad.extend_from_slice(&ctx.consensus_branch.to_le_bytes());
    aad.extend_from_slice(cmx);
    aad.extend_from_slice(epk);
    aad
}

fn out_key_nonce(ovk: &[u8; 32], cmx: &[u8; 32], epk: &[u8; 32]) -> ([u8; 32], [u8; 24]) {
    let key_v = xof(D_OUT_KEY, &[ovk, cmx, epk, b"key"], 32);
    let nonce_v = xof(D_OUT_KEY, &[ovk, cmx, epk, b"nonce"], 24);
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 24];
    key.copy_from_slice(&key_v);
    nonce.copy_from_slice(&nonce_v);
    (key, nonce)
}

fn out_aad(ctx: &NoteContext, cmx: &[u8; 32], epk: &[u8; 32]) -> Vec<u8> {
    let dom = domain_key(D_OUT_AAD);
    let mut aad = Vec::with_capacity(32 + 1 + 4 + 32 + 32);
    aad.extend_from_slice(&dom);
    aad.push(ctx.network_id);
    aad.extend_from_slice(&ctx.consensus_branch.to_le_bytes());
    aad.extend_from_slice(cmx);
    aad.extend_from_slice(epk);
    aad
}

/// Encrypt the 48-byte sender recovery record under `ovk`; returns tag(16) || ct(48).
pub fn encrypt_out_ciphertext(
    ovk: &[u8; 32],
    value_lem: u64,
    rseed: &[u8; 32],
    cmx: &[u8; 32],
    epk: &[u8; 32],
    ctx: &NoteContext,
) -> Result<[u8; OUT_CIPHERTEXT_BYTES], CryptoError> {
    let (key, nonce) = out_key_nonce(ovk, cmx, epk);
    let aad = out_aad(ctx, cmx, epk);
    let mut plaintext = [0u8; 48];
    plaintext[..8].copy_from_slice(&value_lem.to_le_bytes());
    plaintext[8..40].copy_from_slice(rseed);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
    let encrypted = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailure)?;
    if encrypted.len() != 64 {
        return Err(CryptoError::AeadFailure);
    }
    let mut out = [0u8; OUT_CIPHERTEXT_BYTES];
    // tag(16) || ciphertext(48)
    out[..16].copy_from_slice(&encrypted[48..64]);
    out[16..].copy_from_slice(&encrypted[..48]);
    Ok(out)
}

/// Decrypt `out_ciphertext` with `ovk` to recover `(value_lem, rseed)`.
pub fn decrypt_out_ciphertext(
    ovk: &[u8; 32],
    out_ciphertext: &[u8; OUT_CIPHERTEXT_BYTES],
    cmx: &[u8; 32],
    epk: &[u8; 32],
    ctx: &NoteContext,
) -> Result<SenderRecovery, CryptoError> {
    let (key, nonce) = out_key_nonce(ovk, cmx, epk);
    let aad = out_aad(ctx, cmx, epk);
    let mut combined = [0u8; 64];
    combined[..48].copy_from_slice(&out_ciphertext[16..]);
    combined[48..].copy_from_slice(&out_ciphertext[..16]);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &combined,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    if plaintext.len() != 48 {
        return Err(CryptoError::DecryptionFailed);
    }
    if plaintext[40..48].iter().any(|b| *b != 0) {
        return Err(CryptoError::DecryptionFailed);
    }
    let value_lem = u64::from_le_bytes(plaintext[..8].try_into().unwrap());
    let mut rseed = [0u8; 32];
    rseed.copy_from_slice(&plaintext[8..40]);
    Ok(SenderRecovery { value_lem, rseed })
}

/// Encrypt `note` to a `PqHybridReceiver` (X25519 + Kemeleon ML-KEM-1024), binding `cmx`.
///
/// `ovk` is the **sender's** outgoing viewing key used for `out_ciphertext` sender recovery
/// (the sender can later recover `(value, rseed)` from the note they sent).
pub fn encrypt_note(
    recipient: &PqHybridReceiver,
    note: &NotePlaintext,
    cmx: &[u8; 32],
    ctx: &NoteContext,
    ovk: &[u8; 32],
) -> Result<EncryptedNote, CryptoError> {
    if recipient.mlkem_ek.len() != KEMELEON_EK_BYTES {
        return Err(CryptoError::InvalidRecipient("mlkem_ek length"));
    }
    let mut ek_kemeleon = [0u8; KEMELEON_EK_BYTES];
    ek_kemeleon.copy_from_slice(&recipient.mlkem_ek);

    // X25519 ephemeral ECDH.
    let recipient_pk = X25519PublicKey::from(recipient.x25519_pk);
    let esk = EphemeralSecret::random_from_rng(OsRng);
    let epk = X25519PublicKey::from(&esk).to_bytes();
    let shared = esk.diffie_hellman(&recipient_pk);
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidRecipient("low-order X25519 peer key"));
    }
    let ss_ecdh = shared.to_bytes();

    // ML-KEM-1024 encapsulate + Kemeleon encode.
    let (pq_ct, mut ss_mlkem) = mlkem_encaps(&ek_kemeleon)?;

    // View tag from ECDH part only (cheap trial decryption).
    let view_tag = compute_view_tag(&ss_ecdh, &epk, cmx);

    // HKDF-SHA3-256 combiner.
    let (key, nonce) = derive_note_keys(&ss_ecdh, &ss_mlkem, &epk, &pq_ct);

    // AEAD over the 168-byte note plaintext.
    let plaintext = note.to_bytes();
    let aad = note_aad(ctx, cmx, &epk);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
    let ct_aead = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailure)?;
    if ct_aead.len() != AEAD_NOTE_CT_BYTES {
        return Err(CryptoError::AeadFailure);
    }

    let mut enc_ciphertext = [0u8; ENC_CIPHERTEXT_BYTES];
    enc_ciphertext[..KEMELEON_CT_BYTES].copy_from_slice(&pq_ct);
    enc_ciphertext[KEMELEON_CT_BYTES..].copy_from_slice(&ct_aead);

    let out_ciphertext = encrypt_out_ciphertext(ovk, note.value_lem, &note.rseed, cmx, &epk, ctx)?;

    ss_mlkem.zeroize();

    Ok(EncryptedNote {
        epk_x25519: epk,
        view_tag,
        enc_ciphertext,
        out_ciphertext,
    })
}

/// Decrypt a note with the viewing-side material. Verifies the view tag first (cheap),
/// then performs Kemeleon decode + ML-KEM decapsulation + AEAD open + `cm` check.
pub fn decrypt_note(
    material: &DecryptionMaterial,
    enc: &EncryptedNote,
    cmx: &[u8; 32],
    ctx: &NoteContext,
) -> Result<NotePlaintext, CryptoError> {
    let secret = StaticSecret::from(material.x25519_sk);
    let shared = secret.diffie_hellman(&X25519PublicKey::from(enc.epk_x25519));
    // C-3/E-1: reject low-order (non-contributory) ephemeral keys before any KDF/decaps
    // work — mirrors the check done on the encryption side.
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidEphemeralKey);
    }
    let ss_ecdh = shared.to_bytes();
    let expected_tag = compute_view_tag(&ss_ecdh, &enc.epk_x25519, cmx);
    if expected_tag != enc.view_tag {
        return Err(CryptoError::DecryptionFailed);
    }

    let mut pq_ct = [0u8; KEMELEON_CT_BYTES];
    pq_ct.copy_from_slice(&enc.enc_ciphertext[..KEMELEON_CT_BYTES]);
    let mut ss_mlkem = mlkem_decaps(&material.mlkem_seed, &pq_ct)?;
    let (key, nonce) = derive_note_keys(&ss_ecdh, &ss_mlkem, &enc.epk_x25519, &pq_ct);
    ss_mlkem.zeroize();

    let aad = note_aad(ctx, cmx, &enc.epk_x25519);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
    let mut plaintext = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &enc.enc_ciphertext[KEMELEON_CT_BYTES..],
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let note = match NotePlaintext::from_bytes(&plaintext) {
        Ok(n) => n,
        Err(_) => {
            plaintext.zeroize();
            return Err(CryptoError::DecryptionFailed);
        }
    };
    // Zeroize the temporary decrypted buffer (the returned NotePlaintext is the result).
    plaintext.zeroize();

    // Bind the decrypted note to cmx via the commitment.
    let cm = compute_cm(&note).map_err(|_| CryptoError::DecryptionFailed)?;
    let cmx_expected = fp_from_repr(cmx).map_err(|_| CryptoError::DecryptionFailed)?;
    if cm != cmx_expected {
        return Err(CryptoError::DecryptionFailed);
    }
    Ok(note)
}

/// Trial decryption wrapper: never returns a fake zero note; errors are `Unknown(E-0301)`.
pub fn try_decrypt_note(
    material: &DecryptionMaterial,
    enc: &EncryptedNote,
    cmx: &[u8; 32],
    ctx: &NoteContext,
) -> Observed<NotePlaintext> {
    match decrypt_note(material, enc, cmx, ctx) {
        Ok(n) => Observed::Known(n),
        Err(_) => Observed::Unknown("E-0301"),
    }
}

/// Build a real dummy note ciphertext: fresh one-time X25519 + ML-KEM-1024 keys, a fresh
/// value-0 note, real Kemeleon `EncodeCtxt` and real AEAD. Never raw random bytes.
pub fn encrypt_dummy_note(ctx: &NoteContext) -> Result<EncryptedNote, CryptoError> {
    // Fresh one-time X25519 recipient key.
    let mut sk = [0u8; 32];
    OsRng.fill_bytes(&mut sk);
    let dummy_x_sk = StaticSecret::from(sk);
    let dummy_x_pk = X25519PublicKey::from(&dummy_x_sk).to_bytes();
    sk.zeroize();

    // Fresh one-time ML-KEM-1024 recipient key.
    let mut mlkem_seed = [0u8; 64];
    OsRng.fill_bytes(&mut mlkem_seed);
    let (ek_kemeleon, _ek_raw) = mlkem_keypair_from_seed(&mlkem_seed)?;
    mlkem_seed.zeroize();

    let recipient = PqHybridReceiver {
        x25519_pk: dummy_x_pk,
        mlkem_ek: ek_kemeleon.to_vec(),
        kem_suite_id: crate::keys::KEM_SUITE_HYBRID_X25519_MLKEM1024,
    };

    // Fresh value-0 note with a real valid pk_d (fresh random ivk scalar + diversifier).
    let mut wide = [0u8; 64];
    OsRng.fill_bytes(&mut wide);
    let ivk = {
        use ff::FromUniformBytes;
        Fq::from_uniform_bytes(&wide)
    };
    wide.zeroize();
    let mut d = [0u8; 11];
    OsRng.fill_bytes(&mut d);
    let pk_d = compute_pk_d(ivk, &d);
    let mut rho_wide = [0u8; 64];
    OsRng.fill_bytes(&mut rho_wide);
    let rho_fp: Fp = fp_from_uniform_bytes(&rho_wide);
    rho_wide.zeroize();
    let rho = fp_to_repr(rho_fp);
    let note = NotePlaintext::new(0, rho, d, pk_d)?;
    let cmx = fp_to_repr(compute_cm(&note)?);

    let mut ovk = [0u8; 32];
    OsRng.fill_bytes(&mut ovk);
    let enc = encrypt_note(&recipient, &note, &cmx, ctx, &ovk)?;
    ovk.zeroize();
    Ok(enc)
}

/// Silence unused import for `pallas` (kept for type documentation).
#[allow(dead_code)]
fn _pallas_ty(_p: pallas::Point) {}
