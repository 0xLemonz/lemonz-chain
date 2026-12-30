//! `lec-mobile-ffi` — C-ABI + JNI FFI for the Lemonz Chain Android Cloud Miner
//! (Blueprint §8.6.1, §8.6.3).
//!
//! * **Real OHTTP** (RFC 9458) encapsulation/decapsulation using `ohttp` HPKE
//!   (X25519 + HKDF-SHA256 + ChaCha20Poly1305) and `bhttp` (RFC 9292) with strict
//!   single-frame buckets (`16,384 B` / `32,768 B`).
//! * **Ed25519 manifest verification** (`verify_strict`) over the exact canonical
//!   `PinnedConfig.verificationDigest()` layout shared with Kotlin.
//! * **`zu…` unified address validation** via `lec-primitives`.
//! * **No PoW/hash/miner symbols**: this crate never links `lec-pow`/`lec-equihash`.
//!
//! C-ABI entry points live in [`ffi`]; JNI exports for
//! `com.lemonz.cloudminer.core.MobileFfi` are compiled with the `jni` feature.

pub mod ffi;
pub mod manifest;
pub mod ohttp_ffi;

#[cfg(feature = "jni")]
pub mod jni_bridge;

pub use ffi::FFI_ABI_VERSION;
pub use ohttp_ffi::{
    abort_ohttp_request, open_ohttp_response, seal_ohttp_request, FfiError, BUCKET_16K, BUCKET_32K,
};
