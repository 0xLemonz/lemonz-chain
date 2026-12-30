//! BLAKE3 domain separation for Lemonz Chain.
//!
//! `D(name) = BLAKE3("Lemonz LEC v1: " || name)` (Blueprint §1.3). All domain names are
//! `LEC-v1-*` so that the derived domain key is unambiguous across consensus objects.

/// Prefix for all LEC domain-separation hashes.
pub const DOMAIN_PREFIX: &[u8] = b"Lemonz LEC v1: ";

/// Domain names (all `LEC-v1-*`).
pub const D_TXID: &str = "LEC-v1-txid";
pub const D_AUTH: &str = "LEC-v1-auth";
pub const D_WTXID: &str = "LEC-v1-wtxid";
pub const D_SIGHASH: &str = "LEC-v1-sighash";
pub const D_BUNDLE_EFFECT: &str = "LEC-v1-bundle-effect";
pub const D_TRANSPARENT_EFFECT: &str = "LEC-v1-transparent-effect";
pub const D_PROOF: &str = "LEC-v1-proof";
pub const D_BINDING_SIG: &str = "LEC-v1-binding-sig";
pub const D_SPEND_AUTH: &str = "LEC-v1-spend-auth";
pub const D_MEMO_COMMIT: &str = "LEC-v1-memo-commit";
pub const D_MEMO_BODY: &str = "LEC-v1-memo-body";
pub const D_TURNSTILE: &str = "LEC-v1-turnstile";
pub const D_TU_ADDR: &str = "LEC-v1-tu-addr";

/// `D(name) = BLAKE3("Lemonz LEC v1: " || name)`.
pub fn domain_key(name: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(DOMAIN_PREFIX);
    h.update(name.as_bytes());
    *h.finalize().as_bytes()
}

/// Domain-separated digest over a list of byte parts:
/// `BLAKE3(D(name) || part_1 || ... || part_n)`.
pub fn domain_hash(name: &str, parts: &[&[u8]]) -> [u8; 32] {
    let key = domain_key(name);
    let mut h = blake3::Hasher::new_keyed(&key);
    for p in parts {
        h.update(p);
    }
    *h.finalize().as_bytes()
}
