//! BLAKE3 domain separation for `lec-crypto` (all `LEC-v1-*`, Blueprint §1.3).

pub use lec_primitives::hash::{
    domain_hash, domain_key, DOMAIN_PREFIX, D_AUTH, D_BINDING_SIG, D_BUNDLE_EFFECT, D_MEMO_BODY,
    D_MEMO_COMMIT, D_PROOF, D_SIGHASH, D_SPEND_AUTH, D_TRANSPARENT_EFFECT, D_TURNSTILE, D_TU_ADDR,
    D_TXID, D_WTXID,
};

/// RedPallas challenge domain.
pub const D_REDPALLAS: &str = "LEC-v1-redpallas";
/// Pedersen generators V and R.
pub const D_PEDERSEN_V: &str = "LEC-v1-pedersen-v";
pub const D_PEDERSEN_R: &str = "LEC-v1-pedersen-r";
/// Diversifier base point derivation.
pub const D_DIVERSIFY: &str = "LEC-v1-diversify";
/// `PRF^rcm` (note commitment randomness) and related note PRFs.
pub const D_RCM: &str = "LEC-v1-prf-rcm";
pub const D_RHO: &str = "LEC-v1-prf-rho";
pub const D_IVK_TO_SCALAR: &str = "LEC-v1-ivk-toscalar";
pub const D_DIVERSIFIER: &str = "LEC-v1-diversifier";
/// Hybrid note-encryption domains.
pub const D_HYBRID_KEM: &str = "LEC-v1-hybrid-kem";
pub const D_NOTE_AAD: &str = "LEC-v1-note-aad";
pub const D_VIEWTAG: &str = "LEC-v1-viewtag";
pub const D_OUT_KEY: &str = "LEC-v1-out-key";
pub const D_OUT_AAD: &str = "LEC-v1-out-aad";
/// Key hierarchy (hardened-only) domains.
pub const D_MASTER: &str = "Lemonz LEC v1: master key";
pub const D_KEY_SPEND: &str = "LEC-v1-key-spend";
pub const D_KEY_NK: &str = "LEC-v1-key-nk";
pub const D_KEY_OVK: &str = "LEC-v1-key-ovk";
pub const D_KEY_X25519: &str = "LEC-v1-key-x25519";
pub const D_KEY_MLKEM: &str = "LEC-v1-key-mlkem";
pub const D_KEY_TRANSPARENT: &str = "LEC-v1-key-transparent";
pub const D_PRF_EXPAND_SK: &str = "Lemonz LEC v1: PRF^expand_sk";
pub const D_PRF_EXPAND_QK: &str = "Lemonz LEC v1: PRF^expand_qk";
/// ZIP-2005 qk derivation context (exact string from Blueprint §3.2).
pub const D_ZIP2005_QK: &str = "Lemonz LEC ZIP-2005 qk-derivation v1";
/// Kemeleon domain.
pub const D_KEMELEON: &str = "LEC-v1-kemeleon";

/// `BLAKE3` XOF bytes with a domain-separated key.
pub fn xof(name: &str, parts: &[&[u8]], out_len: usize) -> Vec<u8> {
    let key = domain_key(name);
    let mut h = blake3::Hasher::new_keyed(&key);
    for p in parts {
        h.update(p);
    }
    let mut out = vec![0u8; out_len];
    let mut xof = h.finalize_xof();
    xof.fill(&mut out);
    out
}
