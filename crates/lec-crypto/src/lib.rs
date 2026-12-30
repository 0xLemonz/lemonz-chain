#![forbid(unsafe_code)]
//! `lec-crypto` — Lemonz Chain cryptography (Blueprint §3, D-00/D-02/D-09).
//!
//! * Pasta curves (`pallas`/`vesta`), uniform `Poseidon` on Pallas `Fp` with Grain LFSR
//!   parameters and exactly four domain tags (`LEC_POSEIDON_CM`, `LEC_POSEIDON_IVK`,
//!   `LEC_POSEIDON_NCT`, `LEC_POSEIDON_IMT`).
//! * BLAKE3 domain separation (`LEC-v1-*`).
//! * Pedersen `cv`, RedPallas signatures (`rk = RandomizePublic(alpha, ak)`).
//! * Note & Nullifier (`rho_new = nf_old`, bound to `cm`), ZIP-2005 `qsk/qk`.
//! * Hybrid note encryption: X25519 ECDH + ML-KEM-1024 + real Kemeleon encoding
//!   (`EncodeCtxt` = 1,920 B uniform, `EncodeEk(t=76)` = 1,568 B) + XChaCha20-Poly1305,
//!   with a 1-byte view tag.

pub mod domains;
pub mod encryption;
pub mod error;
pub mod field;
pub mod kem;
pub mod keys;
pub mod note;
pub mod pedersen;
pub mod xwing;
pub mod poseidon;
pub mod redpallas;

pub use error::{CryptoError, Observed};
