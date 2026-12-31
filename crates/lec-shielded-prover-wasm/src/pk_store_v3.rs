//! Phase 14B **MASP v3** pinned artifacts and Worker-RAM proving-key handles.
//!
//! Two slots:
//!
//! | slot | circuit | compressed PK | uncompressed PK | VK (embedded) |
//! |---|---|---|---|---|
//! | `0` | `ShieldedActionCircuitV3<2>` (`LECS3`) | 8,007,376 B, `0f0d17c9…146d` | 16,014,704 B, `6ca14030…2852` | 584 B, `03d137e3…f315` |
//! | `1` | `MintNoteCircuit` (`LECM3`) | 368,880 B, `c1544699…4b18` | 737,712 B, `8ba0ef20…0b4f` | 456 B, `66cb9bee…b30f` |
//!
//! ⚠️ single-party testnet setup (NOT mainnet MPC ceremony) — fresh v3 seeds
//! `DEV_SETUP_SEED_K2_V3 = 0x4C45_435F_5348_0303`,
//! `DEV_SETUP_SEED_MINT_V3 = 0x4C45_435F_5348_0304`.

use crate::error::{e1109, ProverError};
use crate::now_ms;
use crate::pk_store::ct_eq_hex;
use ark_bn254::Bn254;
use ark_groth16::ProvingKey;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress, Validate};
use lec_groth16_shielded::{serialize_vk, sha256};
use std::cell::RefCell;

/// Slot 0: `ShieldedActionCircuitV3<2>`.
pub const SLOT_V3: u8 = 0;
/// Slot 1: `MintNoteCircuit`.
pub const SLOT_MINT: u8 = 1;
/// Number of v3 PK slots.
pub const V3_SLOTS: usize = 2;

// ───────────── slot 0: ShieldedActionCircuitV3<2> ─────────────
/// SHA-256 of `pk2_v3_compressed.bin` (8,007,376 B).
pub const PK2_V3_SHA256: &str =
    "0f0d17c9f92c8c999256a055fb9e088881d9c922075a53f5dede9b026c37146d";
/// Exact byte length of the compressed v3 PK.
pub const PK2_V3_BYTES: usize = 8_007_376;
/// SHA-256 of the canonical uncompressed v3 PK (16,014,704 B).
pub const PK2_V3_UNCOMPRESSED_SHA256: &str =
    "6ca1403065d3cd2fa6bdad115d3eb2934ffe3142061a12938c19c48fb6dc2852";
/// Exact byte length of the uncompressed v3 PK.
pub const PK2_V3_UNCOMPRESSED_BYTES: usize = 16_014_704;
/// SHA-256 pin of `vk2_v3.bin` (584 B, embedded).
pub const VK2_V3_SHA256: &str =
    "03d137e3d88bc53eab026e46530b69a521b3db2cc5fa91023a2da6e17e7bf315";
/// Embedded compressed `vk2_v3.bin` (584 B).
pub const VK2_V3_BYTES: &[u8] =
    include_bytes!("../../lec-groth16-shielded/fixtures/vk2_v3.bin");
/// `domain_id_v3 = 5,505,027`.
pub const SHIELDED_V3_DOMAIN_ID: u64 = 5_505_027;

// ───────────── slot 1: MintNoteCircuit ─────────────
/// SHA-256 of `pk_mint_v3_compressed.bin` (368,880 B).
pub const PK_MINT_V3_SHA256: &str =
    "c154469935e0cfce7897d0984e894c16cfae8bf1d4ed75cb60f4be3e31834b18";
/// Exact byte length of the compressed mint PK.
pub const PK_MINT_V3_BYTES: usize = 368_880;
/// SHA-256 of the canonical uncompressed mint PK (737,712 B).
pub const PK_MINT_V3_UNCOMPRESSED_SHA256: &str =
    "8ba0ef2071bd048485eb9e1ee25f7b1da0838b9ab3a5b8c3fbc6d3e7b03e0b4f";
/// Exact byte length of the uncompressed mint PK.
pub const PK_MINT_V3_UNCOMPRESSED_BYTES: usize = 737_712;
/// SHA-256 pin of `vk_mint_v3.bin` (456 B, embedded).
pub const VK_MINT_V3_SHA256: &str =
    "66cb9bee914c71a6c1188e8928393caedcc2c543648039d12541c614cd20b30f";
/// Embedded compressed `vk_mint_v3.bin` (456 B).
pub const VK_MINT_V3_BYTES: &[u8] =
    include_bytes!("../../lec-groth16-shielded/fixtures/vk_mint_v3.bin");
/// `domain_id_mint = 5,505,028`.
pub const SHIELDED_MINT_V3_DOMAIN_ID: u64 = 5_505_028;

const _: () = assert!(VK2_V3_BYTES.len() == 584);
const _: () = assert!(VK_MINT_V3_BYTES.len() == 456);

/// Slot descriptor for the two v3 PKs.
struct SlotSpec {
    pk_sha256: &'static str,
    pk_bytes: usize,
    pk_unc_sha256: &'static str,
    pk_unc_bytes: usize,
    vk_sha256: &'static str,
    vk_bytes: &'static [u8],
}

fn slot_spec(slot: u8) -> Option<SlotSpec> {
    match slot {
        SLOT_V3 => Some(SlotSpec {
            pk_sha256: PK2_V3_SHA256,
            pk_bytes: PK2_V3_BYTES,
            pk_unc_sha256: PK2_V3_UNCOMPRESSED_SHA256,
            pk_unc_bytes: PK2_V3_UNCOMPRESSED_BYTES,
            vk_sha256: VK2_V3_SHA256,
            vk_bytes: VK2_V3_BYTES,
        }),
        SLOT_MINT => Some(SlotSpec {
            pk_sha256: PK_MINT_V3_SHA256,
            pk_bytes: PK_MINT_V3_BYTES,
            pk_unc_sha256: PK_MINT_V3_UNCOMPRESSED_SHA256,
            pk_unc_bytes: PK_MINT_V3_UNCOMPRESSED_BYTES,
            vk_sha256: VK_MINT_V3_SHA256,
            vk_bytes: VK_MINT_V3_BYTES,
        }),
        _ => None,
    }
}

fn unsupported_slot(slot: u8) -> ProverError {
    e1109(
        "UNSUPPORTED_KIND",
        format!("v3 PK slot {slot} is not supported (only 0 = LECS3, 1 = mint)"),
    )
}

thread_local! {
    static PK_V3: RefCell<[Option<ProvingKey<Bn254>>; V3_SLOTS]> =
        const { RefCell::new([None, None]) };
}

/// Compile-time SHA-256 pin of the compressed PK for `slot`.
pub fn pk_v3_sha256_pin(slot: u8) -> Result<String, ProverError> {
    slot_spec(slot)
        .map(|s| s.pk_sha256.to_string())
        .ok_or_else(|| unsupported_slot(slot))
}

/// Compile-time SHA-256 pin of the uncompressed PK for `slot`.
pub fn pk_v3_uncompressed_sha256_pin(slot: u8) -> Result<String, ProverError> {
    slot_spec(slot)
        .map(|s| s.pk_unc_sha256.to_string())
        .ok_or_else(|| unsupported_slot(slot))
}

/// Compile-time SHA-256 pin of the embedded VK for `slot`.
pub fn vk_v3_sha256_pin(slot: u8) -> Result<String, ProverError> {
    slot_spec(slot)
        .map(|s| s.vk_sha256.to_string())
        .ok_or_else(|| unsupported_slot(slot))
}

/// Exact compressed PK byte length for `slot`.
pub fn pk_v3_compressed_bytes(slot: u8) -> Result<u32, ProverError> {
    slot_spec(slot)
        .map(|s| s.pk_bytes as u32)
        .ok_or_else(|| unsupported_slot(slot))
}

/// Exact uncompressed PK byte length for `slot`.
pub fn pk_v3_uncompressed_bytes(slot: u8) -> Result<u32, ProverError> {
    slot_spec(slot)
        .map(|s| s.pk_unc_bytes as u32)
        .ok_or_else(|| unsupported_slot(slot))
}

/// `"lec-shielded-prover-wasm/3 (v3 K=2 vk 03d137e3…, mint vk 66cb9bee…, slots 0|1)"`.
pub fn prover_version_v3() -> String {
    format!(
        "lec-shielded-prover-wasm/3 (v3 K=2 vk {}…, mint vk {}…, slots 0|1)",
        &VK2_V3_SHA256[..8],
        &VK_MINT_V3_SHA256[..8]
    )
}

/// Hash the embedded VK for `slot` and compare with its pinned SHA-256.
pub fn verify_vk_pin_v3(slot: u8) -> Result<(), ProverError> {
    let spec = slot_spec(slot).ok_or_else(|| unsupported_slot(slot))?;
    let digest = sha256(spec.vk_bytes);
    if ct_eq_hex(&digest, spec.vk_sha256) {
        Ok(())
    } else {
        Err(e1109(
            "VK_PIN_MISMATCH",
            format!(
                "embedded v3 vk (slot {slot}) sha256 {} != pinned {}",
                hex::encode(digest),
                spec.vk_sha256
            ),
        ))
    }
}

fn check_vk_of_pk(slot: u8, spec: &SlotSpec, pk: &ProvingKey<Bn254>) -> Result<(), ProverError> {
    let vk_bytes = serialize_vk(&pk.vk);
    if vk_bytes.as_slice() != spec.vk_bytes {
        return Err(e1109(
            "VK_PIN_MISMATCH",
            format!(
                "v3 proving key (slot {slot}) carries vk ({} B) != pinned embedded vk ({} B)",
                vk_bytes.len(),
                spec.vk_bytes.len()
            ),
        ));
    }
    Ok(())
}

fn deserialize_compressed_validated_v3(
    slot: u8,
    spec: &SlotSpec,
    compressed_pk: &[u8],
) -> Result<ProvingKey<Bn254>, ProverError> {
    verify_vk_pin_v3(slot)?;
    if compressed_pk.len() != spec.pk_bytes {
        return Err(e1109(
            "PK_PIN_MISMATCH",
            format!(
                "compressed v3 pk (slot {slot}) is {} B, expected exactly {} B",
                compressed_pk.len(),
                spec.pk_bytes
            ),
        ));
    }
    let digest = sha256(compressed_pk);
    if !ct_eq_hex(&digest, spec.pk_sha256) {
        return Err(e1109(
            "PK_PIN_MISMATCH",
            format!(
                "compressed v3 pk (slot {slot}) sha256 {} != pinned {}",
                hex::encode(digest),
                spec.pk_sha256
            ),
        ));
    }
    let pk =
        ProvingKey::<Bn254>::deserialize_with_mode(compressed_pk, Compress::Yes, Validate::Yes)
            .map_err(|e| {
                e1109(
                    "PK_DESERIALIZE",
                    format!("compressed v3 pk (slot {slot}) rejected: {e}"),
                )
            })?;
    check_vk_of_pk(slot, spec, &pk)?;
    Ok(pk)
}

fn store_pk_v3(slot: u8, pk: ProvingKey<Bn254>) {
    PK_V3.with(|h| {
        h.borrow_mut()[slot as usize] = Some(pk);
    });
}

/// Warm path: pin-check `sha256(uncompressed_pk)` then unchecked deserialize.
pub fn load_pk_uncompressed_unchecked_v3(
    slot: u8,
    uncompressed_pk: &[u8],
) -> Result<(), ProverError> {
    let spec = slot_spec(slot).ok_or_else(|| unsupported_slot(slot))?;
    verify_vk_pin_v3(slot)?;
    if uncompressed_pk.len() != spec.pk_unc_bytes {
        return Err(e1109(
            "PK_PIN_MISMATCH",
            format!(
                "uncompressed v3 pk (slot {slot}) is {} B, expected exactly {} B",
                uncompressed_pk.len(),
                spec.pk_unc_bytes
            ),
        ));
    }
    let digest = sha256(uncompressed_pk);
    if !ct_eq_hex(&digest, spec.pk_unc_sha256) {
        return Err(e1109(
            "PK_PIN_MISMATCH",
            format!(
                "uncompressed v3 pk (slot {slot}) sha256 {} != pinned {}",
                hex::encode(digest),
                spec.pk_unc_sha256
            ),
        ));
    }
    let pk = ProvingKey::<Bn254>::deserialize_with_mode(uncompressed_pk, Compress::No, Validate::No)
        .map_err(|e| {
            e1109(
                "PK_DESERIALIZE",
                format!("uncompressed v3 pk (slot {slot}) rejected: {e}"),
            )
        })?;
    check_vk_of_pk(slot, &spec, &pk)?;
    store_pk_v3(slot, pk);
    Ok(())
}

/// `prover_init_pk_v3(slot, pk_bytes, compressed)` → JSON
/// `{"ok":true,"ms":…,"mode":"compressed"|"cache","bytes":…,"v":3,"slot":…}`.
pub fn prover_init_pk_v3(
    slot: u8,
    pk_bytes: &[u8],
    compressed: bool,
) -> Result<String, ProverError> {
    let spec = slot_spec(slot).ok_or_else(|| unsupported_slot(slot))?;
    let t0 = now_ms();
    if compressed {
        let pk = deserialize_compressed_validated_v3(slot, &spec, pk_bytes)?;
        store_pk_v3(slot, pk);
    } else {
        load_pk_uncompressed_unchecked_v3(slot, pk_bytes)?;
    }
    let ms = now_ms() - t0;
    let mode = if compressed { "compressed" } else { "cache" };
    Ok(format!(
        "{{\"ok\":true,\"ms\":{ms:.1},\"mode\":\"{mode}\",\"bytes\":{},\"v\":3,\"slot\":{slot}}}",
        pk_bytes.len()
    ))
}

/// `prover_pk_uncompressed_v3(slot)` — canonical uncompressed bytes of the loaded PK,
/// for the Worker to frame + store in the Cache API.
pub fn prover_pk_uncompressed_v3(slot: u8) -> Result<Vec<u8>, ProverError> {
    let spec = slot_spec(slot).ok_or_else(|| unsupported_slot(slot))?;
    PK_V3.with(|h| {
        let borrow = h.borrow();
        let pk = borrow[slot as usize].as_ref().ok_or_else(|| {
            e1109(
                "PK_NOT_INITIALIZED",
                format!(
                    "no v3 proving key is loaded in slot {slot} (call prover_init_pk_v3 first)"
                ),
            )
        })?;
        let mut out = Vec::with_capacity(spec.pk_unc_bytes);
        pk.serialize_with_mode(&mut out, Compress::No)
            .map_err(|e| {
                e1109(
                    "PK_SERIALIZE",
                    format!("uncompressed v3 pk (slot {slot}) serialize failed: {e}"),
                )
            })?;
        if out.len() != spec.pk_unc_bytes {
            return Err(e1109(
                "PK_PIN_MISMATCH",
                format!(
                    "uncompressed v3 pk (slot {slot}) serialized to {} B, expected {} B",
                    out.len(),
                    spec.pk_unc_bytes
                ),
            ));
        }
        let digest = sha256(&out);
        if !ct_eq_hex(&digest, spec.pk_unc_sha256) {
            return Err(e1109(
                "PK_PIN_MISMATCH",
                format!(
                    "uncompressed v3 pk (slot {slot}) sha256 {} != pinned {}",
                    hex::encode(digest),
                    spec.pk_unc_sha256
                ),
            ));
        }
        Ok(out)
    })
}

/// `prover_drop_pk_v3(slot)` — drop the v3 PK for `slot` from Worker RAM.
pub fn prover_drop_pk_v3(slot: u8) {
    if (slot as usize) < V3_SLOTS {
        PK_V3.with(|h| {
            h.borrow_mut()[slot as usize] = None;
        });
    }
}

/// Whether the v3 proving key for `slot` is currently loaded.
pub fn pk_is_loaded_v3(slot: u8) -> bool {
    if (slot as usize) >= V3_SLOTS {
        return false;
    }
    PK_V3.with(|h| h.borrow()[slot as usize].is_some())
}

/// Run `f` with a shared reference to the loaded v3 `ProvingKey` for `slot`; fails
/// closed with `E-1109 PK_NOT_INITIALIZED` when no key is loaded.
pub(crate) fn with_pk_v3<T>(
    slot: u8,
    f: impl FnOnce(&ProvingKey<Bn254>) -> Result<T, ProverError>,
) -> Result<T, ProverError> {
    if (slot as usize) >= V3_SLOTS {
        return Err(unsupported_slot(slot));
    }
    PK_V3.with(|h| {
        let borrow = h.borrow();
        let pk = borrow[slot as usize].as_ref().ok_or_else(|| {
            e1109(
                "PK_NOT_INITIALIZED",
                format!(
                    "no v3 proving key is loaded in slot {slot} (call prover_init_pk_v3 first)"
                ),
            )
        })?;
        f(pk)
    })
}
