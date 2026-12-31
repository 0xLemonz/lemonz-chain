//! Phase 9B **v2** pinned artifacts and the Worker-RAM **`pk2_v2`** prover handle.
//!
//! Mirrors `pk_store.rs` (v1, untouched) for `ShieldedActionCircuitV2<K=2>`:
//!
//! | artifact | bytes | SHA-256 |
//! |---|---|---|
//! | `vk2_v2_shielded.bin` (embedded) | 584 | `0e246ab99253f8ee3a744965a3aba9e3b1fad00fef994dd307b539e1121ef6d4` |
//! | `pk2_v2_shielded_compressed.bin` | 7,688,976 | `205fa4b3ce2272b5e8f3aa0fbdbce7574fb5ce1ad0fde7be2803441b3b36a457` |
//! | `pk2_v2_shielded_uncompressed.bin` | 15,377,904 | `aba98ca24675b618b849484f774f599a06f972f4a2c4b48eb5ba694c92904e6e` |
//!
//! ⚠️ single-party testnet setup (NOT mainnet MPC ceremony) — fresh v2 seed
//! `DEV_SETUP_SEED_K2_V2 = 0x4C45_435F_5348_0202`.

use crate::error::{e1109, ProverError};
use crate::now_ms;
use crate::pk_store::ct_eq_hex;
use ark_bn254::Bn254;
use ark_groth16::ProvingKey;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress, Validate};
use lec_groth16_shielded::{serialize_vk, sha256};
use std::cell::RefCell;

/// SHA-256 of the canonical compressed K = 2 **v2** proving key
/// (`research/params/proving_key/pk2_v2_shielded_compressed.bin`, 7,688,976 B).
pub const PK2_V2_SHA256: &str =
    "205fa4b3ce2272b5e8f3aa0fbdbce7574fb5ce1ad0fde7be2803441b3b36a457";
/// Exact byte length of the compressed K = 2 v2 proving key.
pub const PK2_V2_BYTES: usize = 7_688_976;
/// SHA-256 of the canonical uncompressed K = 2 v2 proving key (15,377,904 B).
pub const PK2_V2_UNCOMPRESSED_SHA256: &str =
    "aba98ca24675b618b849484f774f599a06f972f4a2c4b48eb5ba694c92904e6e";
/// Exact byte length of the uncompressed K = 2 v2 proving key.
pub const PK2_V2_UNCOMPRESSED_BYTES: usize = 15_377_904;
/// SHA-256 pin of `vk2_v2_shielded.bin` (584 B, embedded in this wasm).
pub const VK2_V2_SHA256: &str =
    "0e246ab99253f8ee3a744965a3aba9e3b1fad00fef994dd307b539e1121ef6d4";
/// Embedded compressed `vk2_v2_shielded.bin` (584 B).
pub const VK2_V2_BYTES: &[u8] =
    include_bytes!("../../lec-groth16-shielded/fixtures/vk2_v2_shielded.bin");
/// `domain_id_v2 = 5,505,026` bound into every K = 2 v2 proof.
pub const SHIELDED_V2_DOMAIN_ID: u64 = 5_505_026;

const _: () = assert!(VK2_V2_BYTES.len() == 584);

/// The Worker-RAM prover handle: owns the deserialized K = 2 v2 `ProvingKey<Bn254>`.
pub struct ProverPkHandleV2 {
    /// `Some(pk)` while a v2 key is loaded.
    pub pk: Option<ProvingKey<Bn254>>,
}

impl ProverPkHandleV2 {
    const fn empty() -> Self {
        Self { pk: None }
    }
}

thread_local! {
    /// Single-threaded Worker RAM slot holding the deserialized K = 2 v2 proving key.
    static PK2_V2_HANDLE: RefCell<ProverPkHandleV2> = const { RefCell::new(ProverPkHandleV2::empty()) };
}

/// `pk_sha256_pin_v2()` — compile-time pin of the compressed K = 2 v2 proving key.
pub fn pk_sha256_pin_v2() -> String {
    PK2_V2_SHA256.to_string()
}

/// `pk_uncompressed_sha256_pin_v2()` — compile-time pin of the uncompressed v2 PK.
pub fn pk_uncompressed_sha256_pin_v2() -> String {
    PK2_V2_UNCOMPRESSED_SHA256.to_string()
}

/// `vk2_sha256_pin_v2()` — compile-time pin of the embedded `vk2_v2_shielded.bin`.
pub fn vk2_sha256_pin_v2() -> String {
    VK2_V2_SHA256.to_string()
}

/// Exact compressed K = 2 v2 proving-key byte length (7,688,976).
pub fn pk_compressed_bytes_v2() -> u32 {
    PK2_V2_BYTES as u32
}

/// Exact uncompressed K = 2 v2 proving-key byte length (15,377,904).
pub fn pk_uncompressed_bytes_v2() -> u32 {
    PK2_V2_UNCOMPRESSED_BYTES as u32
}

/// `"lec-shielded-prover-wasm/2 (K=2 v2, vk 0e246ab9…, pk 205fa4b3…)"`.
pub fn prover_version_v2() -> String {
    format!(
        "lec-shielded-prover-wasm/2 (K=2 v2, vk {}…, pk {}…)",
        &VK2_V2_SHA256[..8],
        &PK2_V2_SHA256[..8]
    )
}

/// Hash the embedded `vk2_v2_shielded.bin` and compare with [`VK2_V2_SHA256`].
/// Fails closed with `E-1109 VK_PIN_MISMATCH` on any drift.
pub fn verify_vk_pin_v2() -> Result<(), ProverError> {
    let digest = sha256(VK2_V2_BYTES);
    if ct_eq_hex(&digest, VK2_V2_SHA256) {
        Ok(())
    } else {
        Err(e1109(
            "VK_PIN_MISMATCH",
            format!(
                "embedded vk2_v2_shielded.bin sha256 {} != pinned {}",
                hex::encode(digest),
                VK2_V2_SHA256
            ),
        ))
    }
}

fn check_vk_of_pk_v2(pk: &ProvingKey<Bn254>) -> Result<(), ProverError> {
    let vk_bytes = serialize_vk(&pk.vk);
    if vk_bytes.as_slice() != VK2_V2_BYTES {
        return Err(e1109(
            "VK_PIN_MISMATCH",
            format!(
                "v2 proving key carries vk ({} B) != pinned vk2_v2_shielded.bin ({} B)",
                vk_bytes.len(),
                VK2_V2_BYTES.len()
            ),
        ));
    }
    Ok(())
}

fn unsupported_kind_v2(kind: u8) -> ProverError {
    e1109(
        "UNSUPPORTED_KIND",
        format!("v2 bundle kind {kind} is not supported by this build (only K=2)"),
    )
}

fn deserialize_compressed_validated_v2(
    compressed_pk: &[u8],
) -> Result<ProvingKey<Bn254>, ProverError> {
    verify_vk_pin_v2()?;
    if compressed_pk.len() != PK2_V2_BYTES {
        return Err(e1109(
            "PK_PIN_MISMATCH",
            format!(
                "compressed v2 pk is {} B, expected exactly {PK2_V2_BYTES} B",
                compressed_pk.len()
            ),
        ));
    }
    let digest = sha256(compressed_pk);
    if !ct_eq_hex(&digest, PK2_V2_SHA256) {
        return Err(e1109(
            "PK_PIN_MISMATCH",
            format!(
                "compressed v2 pk sha256 {} != pinned {PK2_V2_SHA256}",
                hex::encode(digest)
            ),
        ));
    }
    let pk =
        ProvingKey::<Bn254>::deserialize_with_mode(compressed_pk, Compress::Yes, Validate::Yes)
            .map_err(|e| e1109("PK_DESERIALIZE", format!("compressed v2 pk rejected: {e}")))?;
    check_vk_of_pk_v2(&pk)?;
    Ok(pk)
}

fn store_pk_v2(pk: ProvingKey<Bn254>) {
    PK2_V2_HANDLE.with(|h| {
        h.borrow_mut().pk = Some(pk);
    });
}

/// Cold path: pin-check + validated-deserialize the compressed K = 2 v2 proving key
/// and keep it in the Worker-RAM handle.
fn load_pk_compressed_validated_v2(compressed_pk: &[u8]) -> Result<(), ProverError> {
    let pk = deserialize_compressed_validated_v2(compressed_pk)?;
    store_pk_v2(pk);
    Ok(())
}

/// Warm path: verify `sha256(uncompressed_pk) == PK2_V2_UNCOMPRESSED_SHA256` then
/// `ProvingKey::deserialize_with_mode(Compress::No, Validate::No)` and keep it in RAM.
pub fn load_pk_uncompressed_unchecked_v2(uncompressed_pk: &[u8]) -> Result<(), ProverError> {
    verify_vk_pin_v2()?;
    if uncompressed_pk.len() != PK2_V2_UNCOMPRESSED_BYTES {
        return Err(e1109(
            "PK_PIN_MISMATCH",
            format!(
                "uncompressed v2 pk is {} B, expected exactly {PK2_V2_UNCOMPRESSED_BYTES} B",
                uncompressed_pk.len()
            ),
        ));
    }
    let digest = sha256(uncompressed_pk);
    if !ct_eq_hex(&digest, PK2_V2_UNCOMPRESSED_SHA256) {
        return Err(e1109(
            "PK_PIN_MISMATCH",
            format!(
                "uncompressed v2 pk sha256 {} != pinned {PK2_V2_UNCOMPRESSED_SHA256}",
                hex::encode(digest)
            ),
        ));
    }
    let pk = ProvingKey::<Bn254>::deserialize_with_mode(uncompressed_pk, Compress::No, Validate::No)
        .map_err(|e| e1109("PK_DESERIALIZE", format!("uncompressed v2 pk rejected: {e}")))?;
    check_vk_of_pk_v2(&pk)?;
    store_pk_v2(pk);
    Ok(())
}

/// `prover_init_pk_v2(kind, pk_bytes, compressed)` → JSON
/// `{"ok":true,"ms":…,"mode":"compressed"|"cache","bytes":…}`.
pub fn prover_init_pk_v2(
    kind: u8,
    pk_bytes: &[u8],
    compressed: bool,
) -> Result<String, ProverError> {
    if kind != 2 {
        return Err(unsupported_kind_v2(kind));
    }
    let t0 = now_ms();
    if compressed {
        load_pk_compressed_validated_v2(pk_bytes)?;
    } else {
        load_pk_uncompressed_unchecked_v2(pk_bytes)?;
    }
    let ms = now_ms() - t0;
    let mode = if compressed { "compressed" } else { "cache" };
    Ok(format!(
        "{{\"ok\":true,\"ms\":{ms:.1},\"mode\":\"{mode}\",\"bytes\":{},\"v\":2}}",
        pk_bytes.len()
    ))
}

/// `prover_pk_uncompressed_v2(kind)` — canonical 15,377,904 B uncompressed bytes of the
/// loaded K = 2 v2 proving key, for the Worker to frame + store in the Cache API.
pub fn prover_pk_uncompressed_v2(kind: u8) -> Result<Vec<u8>, ProverError> {
    if kind != 2 {
        return Err(unsupported_kind_v2(kind));
    }
    PK2_V2_HANDLE.with(|h| {
        let borrow = h.borrow();
        let pk = borrow.pk.as_ref().ok_or_else(|| {
            e1109(
                "PK_NOT_INITIALIZED",
                "no K=2 v2 proving key is loaded in this Worker (call prover_init_pk_v2 first)",
            )
        })?;
        let mut out = Vec::with_capacity(PK2_V2_UNCOMPRESSED_BYTES);
        pk.serialize_with_mode(&mut out, Compress::No)
            .map_err(|e| e1109("PK_SERIALIZE", format!("uncompressed v2 pk serialize failed: {e}")))?;
        if out.len() != PK2_V2_UNCOMPRESSED_BYTES {
            return Err(e1109(
                "PK_PIN_MISMATCH",
                format!(
                    "uncompressed v2 pk serialized to {} B, expected {PK2_V2_UNCOMPRESSED_BYTES} B",
                    out.len()
                ),
            ));
        }
        let digest = sha256(&out);
        if !ct_eq_hex(&digest, PK2_V2_UNCOMPRESSED_SHA256) {
            return Err(e1109(
                "PK_PIN_MISMATCH",
                format!(
                    "uncompressed v2 pk sha256 {} != pinned {PK2_V2_UNCOMPRESSED_SHA256}",
                    hex::encode(digest)
                ),
            ));
        }
        Ok(out)
    })
}

/// `prover_drop_pk_v2(kind)` — drop the v2 PK from Worker RAM.
pub fn prover_drop_pk_v2(kind: u8) {
    if kind == 2 {
        PK2_V2_HANDLE.with(|h| {
            h.borrow_mut().pk = None;
        });
    }
}

/// Whether a K = 2 v2 proving key is currently loaded in this Worker.
pub fn pk_is_loaded_v2() -> bool {
    PK2_V2_HANDLE.with(|h| h.borrow().pk.is_some())
}

/// Run `f` with a shared reference to the loaded K = 2 v2 `ProvingKey`; fails closed
/// with `E-1109 PK_NOT_INITIALIZED` when no key is loaded.
pub(crate) fn with_pk2_v2<T>(
    f: impl FnOnce(&ProvingKey<Bn254>) -> Result<T, ProverError>,
) -> Result<T, ProverError> {
    PK2_V2_HANDLE.with(|h| {
        let borrow = h.borrow();
        let pk = borrow.pk.as_ref().ok_or_else(|| {
            e1109(
                "PK_NOT_INITIALIZED",
                "no K=2 v2 proving key is loaded in this Worker (call prover_init_pk_v2 first)",
            )
        })?;
        f(pk)
    })
}
