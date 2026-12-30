//! 1-Byte View Tag fast trial decryption (Blueprint §3.8 step 5, §7.5 step 3).
//!
//! The fast path performs **only** X25519 Diffie-Hellman + `BLAKE3(D_VIEWTAG || ss ||
//! epk || cmx)[0]`. Only when the tag matches (false positive 1/256) do ML-KEM
//! decapsulation and AEAD run. A tag match with a failed decap/AEAD is explicitly
//! `Observed::Unknown("E-0301")` — never a zero note.

use lec_crypto::encryption::{compute_view_tag, decrypt_note, EncryptedNote, NoteContext};
use lec_crypto::error::Observed;
use lec_crypto::keys::DecryptionMaterial;
use lec_crypto::note::NotePlaintext;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

/// Result of scanning one action's 1-byte view tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ViewTagOutcome {
    /// View tag does not match (no decryption attempted).
    NoMatch,
    /// View tag matched and the note decrypted to `note`.
    Decrypted(NotePlaintext),
    /// View tag matched but decapsulation/AEAD/commitment failed → `E-0301`.
    DecryptFailed,
}

impl ViewTagOutcome {
    /// Convert into the `Observed<NotePlaintext>` error model.
    /// `None` means no view-tag match (the action is not ours).
    pub fn observed(&self) -> Option<Observed<NotePlaintext>> {
        match self {
            ViewTagOutcome::NoMatch => None,
            ViewTagOutcome::Decrypted(n) => Some(Observed::Known(*n)),
            ViewTagOutcome::DecryptFailed => Some(Observed::Unknown("E-0301")),
        }
    }
}

/// Fast 1-byte view-tag check using only X25519 ECDH (no ML-KEM work).
pub fn quick_view_tag_match(
    material: &DecryptionMaterial,
    epk_x25519: &[u8; 32],
    view_tag: u8,
    cmx: &[u8; 32],
) -> bool {
    let secret = StaticSecret::from(material.x25519_sk);
    let shared = secret.diffie_hellman(&X25519PublicKey::from(*epk_x25519));
    if !shared.was_contributory() {
        return false;
    }
    let ss_ecdh = shared.to_bytes();
    compute_view_tag(&ss_ecdh, epk_x25519, cmx) == view_tag
}

/// Full trial decryption of one action: fast view-tag check first, then hybrid
/// decapsulation + AEAD + `cm` binding only on a tag match.
pub fn scan_action(
    material: &DecryptionMaterial,
    enc: &EncryptedNote,
    cmx: &[u8; 32],
    ctx: &NoteContext,
) -> ViewTagOutcome {
    if !quick_view_tag_match(material, &enc.epk_x25519, enc.view_tag, cmx) {
        return ViewTagOutcome::NoMatch;
    }
    match decrypt_note(material, enc, cmx, ctx) {
        Ok(note) => ViewTagOutcome::Decrypted(note),
        Err(_) => ViewTagOutcome::DecryptFailed,
    }
}

/// Convenience wrapper returning `Observed<NotePlaintext>` for a candidate action.
pub fn trial_decrypt_observed(
    material: &DecryptionMaterial,
    enc: &EncryptedNote,
    cmx: &[u8; 32],
    ctx: &NoteContext,
) -> Option<Observed<NotePlaintext>> {
    scan_action(material, enc, cmx, ctx).observed()
}

/// Counts for a scan pass over a compact block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScanCounters {
    /// Actions checked (view tag evaluated).
    pub actions_scanned: u64,
    /// Actions whose 1-byte view tag matched.
    pub view_tag_matches: u64,
    /// Notes successfully decrypted.
    pub notes_decrypted: u64,
    /// View-tag matches whose decrypt failed (`E-0301`).
    pub decrypt_failures: u64,
    /// View-tag matches that could not be decrypted because only a ciphertext prefix
    /// was available (`E-0403`, incomplete compact data).
    pub incomplete_matches: u64,
}

impl ScanCounters {
    pub fn merge(&mut self, other: &ScanCounters) {
        self.actions_scanned += other.actions_scanned;
        self.view_tag_matches += other.view_tag_matches;
        self.notes_decrypted += other.notes_decrypted;
        self.decrypt_failures += other.decrypt_failures;
        self.incomplete_matches += other.incomplete_matches;
    }
}
