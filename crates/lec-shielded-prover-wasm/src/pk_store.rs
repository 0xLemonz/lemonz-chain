//! Pinned-artifact checks and the single-threaded **prover PK handle** held in the
//! Web Worker's RAM.
//!
//! Two load paths for the K = 2 proving key (single-party testnet setup — NOT a
//! mainnet MPC ceremony):
//!
//! 1. **Cold path** — `compressed_pk` (7,496,816 B, SHA-256 pinned): the entire file
//!    is hash-checked against [`PK2_SHA256`] *before* deserialization, then
//!    `ProvingKey::deserialize_with_mode(Compress::Yes, Validate::Yes)` runs once
//!    (~14.8 s in wasm, measured Wave 7B) and the `pk.vk` inside is hash-checked
//!    against [`VK2_SHA256`]. [`decompress_and_serialize_pk`] returns the canonical
//!    14,993,584 B uncompressed form (SHA-256 [`PK2_UNCOMPRESSED_SHA256`]) for the
//!    Worker to put in the Cache API.
//! 2. **Warm path** — `uncompressed_pk` from Cache API: hash-checked against
//!    [`PK2_UNCOMPRESSED_SHA256`], then `ProvingKey::deserialize_with_mode(Compress::No,
//!    Validate::No)` (**53 ms** in wasm, measured Wave 7B — 279× faster).
//!
//! The deserialized `ProvingKey<Bn254>` lives in a `thread_local!` slot (wasm is
//! single-threaded inside the dedicated Web Worker) until [`prover_drop_pk`].

use crate::error::{e1109, ProverError};
use crate::now_ms;
use ark_bn254::Bn254;
use ark_groth16::ProvingKey;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress, Validate};
use lec_groth16_shielded::{serialize_vk, sha256};
use std::cell::RefCell;

/// SHA-256 of the canonical compressed K = 2 proving key
/// (`research/params/proving_key/pk2_shielded_compressed.bin`, 7,496,816 B).
pub const PK2_SHA256: &str =
    "e7107e874cc0e02bfab63bc7450a7fb7e704290343dc6951d7358e31e94cf877";
/// Exact byte length of the compressed K = 2 proving key.
pub const PK2_BYTES: usize = 7_496_816;
/// SHA-256 of the canonical uncompressed K = 2 proving key (14,993,584 B).
pub const PK2_UNCOMPRESSED_SHA256: &str =
    "c3a0658a5f5dc8297a64b4cac531549ce46bede99876209e8f30c776ac09da0a";
/// Exact byte length of the uncompressed K = 2 proving key.
pub const PK2_UNCOMPRESSED_BYTES: usize = 14_993_584;
/// SHA-256 pin of `vk2_shielded.bin` (552 B, embedded in this wasm).
pub const VK2_SHA256: &str =
    "7fb92c5dcfbf6657d96036c28fd5aee784115a0a827a439d43b601c91a02832f";
/// Embedded compressed `vk2_shielded.bin` (552 B) — the same bytes pinned by
/// `lec-groth16-gate` / `apps/cloud/src/shielded-vk-embedded.ts`.
pub const VK2_BYTES: &[u8] = include_bytes!("../../lec-groth16-shielded/fixtures/vk2_shielded.bin");
/// `domain_id = 5,505,025` bound into every K = 2 proof.
pub const SHIELDED_DOMAIN_ID: u64 = 5_505_025;

const _: () = assert!(VK2_BYTES.len() == 552);

/// The Worker-RAM prover handle: owns the deserialized K = 2 `ProvingKey<Bn254>`.
pub struct ProverPkHandle {
    /// `Some(pk)` while a key is loaded.
    pub pk: Option<ProvingKey<Bn254>>,
}

impl ProverPkHandle {
    const fn empty() -> Self {
        Self { pk: None }
    }
}

thread_local! {
    /// Single-threaded Worker RAM slot holding the deserialized K = 2 proving key.
    static PK2_HANDLE: RefCell<ProverPkHandle> = const { RefCell::new(ProverPkHandle::empty()) };
}

/// Lowercase hex SHA-256 of an arbitrary byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(sha256(bytes))
}

/// Constant-time equality of a 32-byte digest with a lowercase hex pin.
pub(crate) fn ct_eq_hex(digest: &[u8; 32], pin_hex: &str) -> bool {
    let Ok(pin) = hex::decode(pin_hex) else {
        return false;
    };
    if pin.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= digest[i] ^ pin[i];
    }
    diff == 0
}

/// `pk_sha256_pin()` — compile-time pin of the compressed K = 2 proving key.
pub fn pk_sha256_pin() -> String {
    PK2_SHA256.to_string()
}

/// `vk2_sha256_pin()` — compile-time pin of the embedded `vk2_shielded.bin`.
pub fn vk2_sha256_pin() -> String {
    VK2_SHA256.to_string()
}

/// Compile-time pin of the canonical uncompressed K = 2 proving key (Cache API frame).
pub fn pk_uncompressed_sha256_pin() -> String {
    PK2_UNCOMPRESSED_SHA256.to_string()
}

/// `"lec-shielded-prover-wasm/1 (K=2, vk 7fb92c5d…)"`.
pub fn prover_version() -> String {
    format!(
        "lec-shielded-prover-wasm/1 (K=2, vk {}…, pk {}…)",
        &VK2_SHA256[..8],
        &PK2_SHA256[..8]
    )
}

/// Hash the embedded `vk2_shielded.bin` and compare with [`VK2_SHA256`].
/// Fails closed with `E-1109 VK_PIN_MISMATCH` on any drift.
pub fn verify_vk_pin() -> Result<(), ProverError> {
    let digest = sha256(VK2_BYTES);
    if ct_eq_hex(&digest, VK2_SHA256) {
        Ok(())
    } else {
        Err(e1109(
            "VK_PIN_MISMATCH",
            format!(
                "embedded vk2_shielded.bin sha256 {} != pinned {}",
                hex::encode(digest),
                VK2_SHA256
            ),
        ))
    }
}

fn check_vk_of_pk(pk: &ProvingKey<Bn254>) -> Result<(), ProverError> {
    let vk_bytes = serialize_vk(&pk.vk);
    if vk_bytes.as_slice() != VK2_BYTES {
        return Err(e1109(
            "VK_PIN_MISMATCH",
            format!(
                "proving key carries vk ({} B) != pinned vk2_shielded.bin ({} B)",
                vk_bytes.len(),
                VK2_BYTES.len()
            ),
        ));
    }
    Ok(())
}

fn unsupported_kind(kind: u8) -> ProverError {
    e1109(
        "UNSUPPORTED_KIND",
        format!("bundle kind {kind} is not supported by this build (only K=2)"),
    )
}

/// Verify pins and deserialize a compressed K = 2 proving key with full validation.
fn deserialize_compressed_validated(
    compressed_pk: &[u8],
) -> Result<ProvingKey<Bn254>, ProverError> {
    verify_vk_pin()?;
    if compressed_pk.len() != PK2_BYTES {
        return Err(e1109(
            "PK_PIN_MISMATCH",
            format!(
                "compressed pk is {} B, expected exactly {PK2_BYTES} B",
                compressed_pk.len()
            ),
        ));
    }
    let digest = sha256(compressed_pk);
    if !ct_eq_hex(&digest, PK2_SHA256) {
        return Err(e1109(
            "PK_PIN_MISMATCH",
            format!(
                "compressed pk sha256 {} != pinned {PK2_SHA256}",
                hex::encode(digest)
            ),
        ));
    }
    let pk = ProvingKey::<Bn254>::deserialize_with_mode(compressed_pk, Compress::Yes, Validate::Yes)
        .map_err(|e| e1109("PK_DESERIALIZE", format!("compressed pk rejected: {e}")))?;
    check_vk_of_pk(&pk)?;
    Ok(pk)
}

fn store_pk(pk: ProvingKey<Bn254>) {
    PK2_HANDLE.with(|h| {
        h.borrow_mut().pk = Some(pk);
    });
}

/// Cold path, step 1 (brief API): verify the SHA-256 pin, deserialize the compressed
/// K = 2 proving key **once** with `Validate::Yes`, store it in the Worker-RAM handle
/// and return the canonical uncompressed bytes (14,993,584 B, SHA-256
/// [`PK2_UNCOMPRESSED_SHA256`]) that the Worker frames and puts in the Cache API.
///
/// Errors: `E-1109 PK_PIN_MISMATCH` (length / SHA-256 / vk drift),
/// `E-1109 PK_DESERIALIZE`, `E-1109 VK_PIN_MISMATCH`.
pub fn decompress_and_serialize_pk(compressed_pk: &[u8]) -> Result<Vec<u8>, ProverError> {
    let pk = deserialize_compressed_validated(compressed_pk)?;
    let mut out = Vec::with_capacity(PK2_UNCOMPRESSED_BYTES);
    pk.serialize_with_mode(&mut out, Compress::No)
        .map_err(|e| e1109("PK_SERIALIZE", format!("uncompressed pk serialize failed: {e}")))?;
    if out.len() != PK2_UNCOMPRESSED_BYTES {
        return Err(e1109(
            "PK_PIN_MISMATCH",
            format!(
                "uncompressed pk serialized to {} B, expected {PK2_UNCOMPRESSED_BYTES} B",
                out.len()
            ),
        ));
    }
    let digest = sha256(&out);
    if !ct_eq_hex(&digest, PK2_UNCOMPRESSED_SHA256) {
        return Err(e1109(
            "PK_PIN_MISMATCH",
            format!(
                "uncompressed pk sha256 {} != pinned {PK2_UNCOMPRESSED_SHA256}",
                hex::encode(digest)
            ),
        ));
    }
    store_pk(pk);
    Ok(out)
}

/// Cold path alternative: verify pins + `Validate::Yes` deserialize and keep the PK in
/// the Worker-RAM handle (no uncompressed export).
fn load_pk_compressed_validated(compressed_pk: &[u8]) -> Result<(), ProverError> {
    let pk = deserialize_compressed_validated(compressed_pk)?;
    store_pk(pk);
    Ok(())
}

/// Warm path (brief API): verify `sha256(uncompressed_pk) == PK2_UNCOMPRESSED_SHA256`
/// (constant-time) then `ProvingKey::deserialize_with_mode(Compress::No, Validate::No)`
/// (~53 ms in wasm) and keep it in the Worker-RAM handle.
///
/// "Unchecked" refers only to arkworks group-element validation — the bytes are
/// trusted because they are hash-pinned to the exact canonical serialization of the
/// compressed-pin-verified key, and `pk.vk` is re-checked byte-for-byte against the
/// embedded `vk2_shielded.bin` after deserialization.
pub fn load_pk_uncompressed_unchecked(uncompressed_pk: &[u8]) -> Result<(), ProverError> {
    verify_vk_pin()?;
    if uncompressed_pk.len() != PK2_UNCOMPRESSED_BYTES {
        return Err(e1109(
            "PK_PIN_MISMATCH",
            format!(
                "uncompressed pk is {} B, expected exactly {PK2_UNCOMPRESSED_BYTES} B",
                uncompressed_pk.len()
            ),
        ));
    }
    let digest = sha256(uncompressed_pk);
    if !ct_eq_hex(&digest, PK2_UNCOMPRESSED_SHA256) {
        return Err(e1109(
            "PK_PIN_MISMATCH",
            format!(
                "uncompressed pk sha256 {} != pinned {PK2_UNCOMPRESSED_SHA256}",
                hex::encode(digest)
            ),
        ));
    }
    let pk = ProvingKey::<Bn254>::deserialize_with_mode(uncompressed_pk, Compress::No, Validate::No)
        .map_err(|e| e1109("PK_DESERIALIZE", format!("uncompressed pk rejected: {e}")))?;
    check_vk_of_pk(&pk)?;
    store_pk(pk);
    Ok(())
}

/// `prover_init_pk(kind, pk_bytes, compressed)` (blueprint §3.4).
///
/// * `compressed = true` → cold path (pin → validated deserialize → store);
/// * `compressed = false` → warm Cache-API path (pin → unchecked deserialize → store).
///
/// Returns JSON `{"ok":true,"ms":<elapsed>,"mode":"compressed"|"cache","bytes":<len>}`.
pub fn prover_init_pk(
    kind: u8,
    pk_bytes: &[u8],
    compressed: bool,
) -> Result<String, ProverError> {
    if kind != 2 {
        return Err(unsupported_kind(kind));
    }
    let t0 = now_ms();
    if compressed {
        load_pk_compressed_validated(pk_bytes)?;
    } else {
        load_pk_uncompressed_unchecked(pk_bytes)?;
    }
    let ms = now_ms() - t0;
    let mode = if compressed { "compressed" } else { "cache" };
    Ok(format!(
        "{{\"ok\":true,\"ms\":{ms:.1},\"mode\":\"{mode}\",\"bytes\":{}}}",
        pk_bytes.len()
    ))
}

/// `prover_pk_uncompressed(kind)` — canonical uncompressed bytes (14,993,584 B) of the
/// loaded K = 2 proving key, for the Worker to frame + store in the Cache API.
pub fn prover_pk_uncompressed(kind: u8) -> Result<Vec<u8>, ProverError> {
    if kind != 2 {
        return Err(unsupported_kind(kind));
    }
    PK2_HANDLE.with(|h| {
        let borrow = h.borrow();
        let pk = borrow.pk.as_ref().ok_or_else(|| {
            e1109(
                "PK_NOT_INITIALIZED",
                "no K=2 proving key is loaded in this Worker (call prover_init_pk first)",
            )
        })?;
        let mut out = Vec::with_capacity(PK2_UNCOMPRESSED_BYTES);
        pk.serialize_with_mode(&mut out, Compress::No)
            .map_err(|e| e1109("PK_SERIALIZE", format!("uncompressed pk serialize failed: {e}")))?;
        if out.len() != PK2_UNCOMPRESSED_BYTES {
            return Err(e1109(
                "PK_PIN_MISMATCH",
                format!(
                    "uncompressed pk serialized to {} B, expected {PK2_UNCOMPRESSED_BYTES} B",
                    out.len()
                ),
            ));
        }
        let digest = sha256(&out);
        if !ct_eq_hex(&digest, PK2_UNCOMPRESSED_SHA256) {
            return Err(e1109(
                "PK_PIN_MISMATCH",
                format!(
                    "uncompressed pk sha256 {} != pinned {PK2_UNCOMPRESSED_SHA256}",
                    hex::encode(digest)
                ),
            ));
        }
        Ok(out)
    })
}

/// `prover_drop_pk(kind)` — drop the PK from Worker RAM (e.g. on pagehide / lock).
pub fn prover_drop_pk(kind: u8) {
    if kind == 2 {
        PK2_HANDLE.with(|h| {
            h.borrow_mut().pk = None;
        });
    }
}

/// Whether a K = 2 proving key is currently loaded in this Worker.
pub fn pk_is_loaded() -> bool {
    PK2_HANDLE.with(|h| h.borrow().pk.is_some())
}

/// Run `f` with a shared reference to the loaded K = 2 `ProvingKey`; fails closed
/// with `E-1109 PK_NOT_INITIALIZED` when no key is loaded.
pub(crate) fn with_pk2<T>(
    f: impl FnOnce(&ProvingKey<Bn254>) -> Result<T, ProverError>,
) -> Result<T, ProverError> {
    PK2_HANDLE.with(|h| {
        let borrow = h.borrow();
        let pk = borrow.pk.as_ref().ok_or_else(|| {
            e1109(
                "PK_NOT_INITIALIZED",
                "no K=2 proving key is loaded in this Worker (call prover_init_pk first)",
            )
        })?;
        f(pk)
    })
}
