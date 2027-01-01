//! wasm-bindgen JS surface (compiled only for `wasm32-unknown-unknown`).
//!
//! Every export is a thin wrapper over the native-tested core in the crate root.
//! Errors become JS `Error` objects whose message is `<code> <KIND>: <detail>`
//! (e.g. `E-1109 PK_PIN_MISMATCH: …`), so the Worker can split on the first `:` and
//! surface the stable `lec_code`.

use crate::error::ProverError;
use wasm_bindgen::prelude::*;

fn to_js(error: ProverError) -> JsError {
    JsError::new(&error.to_string())
}

/// `"lec-shielded-prover-wasm/1 (K=2, vk 7fb92c5d…, pk e7107e87…)"`.
#[wasm_bindgen]
pub fn prover_version() -> String {
    crate::pk_store::prover_version()
}

/// Lowercase hex SHA-256 of arbitrary bytes (utility for pin checks / cache frames).
#[wasm_bindgen]
pub fn sha256_hex(bytes: &[u8]) -> String {
    crate::pk_store::sha256_hex(bytes)
}

/// Compile-time SHA-256 pin of the compressed K = 2 proving key.
#[wasm_bindgen]
pub fn pk_sha256_pin() -> String {
    crate::pk_store::pk_sha256_pin()
}

/// Compile-time SHA-256 pin of the canonical uncompressed K = 2 proving key.
#[wasm_bindgen]
pub fn pk_uncompressed_sha256_pin() -> String {
    crate::pk_store::pk_uncompressed_sha256_pin()
}

/// Compile-time SHA-256 pin of the embedded `vk2_shielded.bin`.
#[wasm_bindgen]
pub fn vk2_sha256_pin() -> String {
    crate::pk_store::vk2_sha256_pin()
}

/// Exact compressed K = 2 proving-key byte length (7,496,816).
#[wasm_bindgen]
pub fn pk_compressed_bytes() -> u32 {
    crate::pk_store::PK2_BYTES as u32
}

/// Exact uncompressed K = 2 proving-key byte length (14,993,584).
#[wasm_bindgen]
pub fn pk_uncompressed_bytes() -> u32 {
    crate::pk_store::PK2_UNCOMPRESSED_BYTES as u32
}

/// Hash the embedded `vk2_shielded.bin` and compare with the pinned SHA-256.
#[wasm_bindgen]
pub fn verify_vk_pin() -> Result<(), JsError> {
    crate::pk_store::verify_vk_pin().map_err(to_js)
}

/// Cold path: pin-check + validated-deserialize the compressed K = 2 proving key,
/// keep it in Worker RAM, and return the canonical 14,993,584 B uncompressed bytes
/// for the Cache API.
#[wasm_bindgen]
pub fn decompress_and_serialize_pk(compressed_pk: &[u8]) -> Result<Vec<u8>, JsError> {
    crate::pk_store::decompress_and_serialize_pk(compressed_pk).map_err(to_js)
}

/// Warm path: pin-check the cached uncompressed K = 2 proving key and load it
/// unchecked (53 ms in wasm) into Worker RAM.
#[wasm_bindgen]
pub fn load_pk_uncompressed_unchecked(uncompressed_pk: &[u8]) -> Result<(), JsError> {
    crate::pk_store::load_pk_uncompressed_unchecked(uncompressed_pk).map_err(to_js)
}

/// Blueprint §3.4 `prover_init_pk(kind, pk_bytes, compressed)` → JSON
/// `{"ok":true,"ms":…,"mode":"compressed"|"cache","bytes":…}`.
#[wasm_bindgen]
pub fn prover_init_pk(
    kind: u8,
    pk_bytes: &[u8],
    compressed: bool,
) -> Result<String, JsError> {
    crate::pk_store::prover_init_pk(kind, pk_bytes, compressed).map_err(to_js)
}

/// Blueprint §3.4 `prover_pk_uncompressed(kind)` → 14,993,584 B for the Cache API.
#[wasm_bindgen]
pub fn prover_pk_uncompressed(kind: u8) -> Result<Vec<u8>, JsError> {
    crate::pk_store::prover_pk_uncompressed(kind).map_err(to_js)
}

/// Blueprint §3.4 `prover_drop_pk(kind)`.
#[wasm_bindgen]
pub fn prover_drop_pk(kind: u8) {
    crate::pk_store::prover_drop_pk(kind);
}

/// Prove a canonical K = 2 `LECW1` witness (2,555 B) → canonical 404-byte `LECS1`
/// bundle (real CSPRNG Groth16 proof, internally self-verified).
#[wasm_bindgen]
pub fn prove_shielded_bundle_lecs1(witness_lecw1: &[u8]) -> Result<Vec<u8>, JsError> {
    crate::prove_shielded_bundle_lecs1(witness_lecw1).map_err(to_js)
}

/// Blueprint §3.4 alias of [`prove_shielded_bundle_lecs1`].
#[wasm_bindgen]
pub fn prove_lecs1(witness: &[u8]) -> Result<Vec<u8>, JsError> {
    crate::prove_shielded_bundle_lecs1(witness).map_err(to_js)
}

/// Local self-check of a `LECS1` bundle against the embedded pinned `vk2` + policy.
#[wasm_bindgen]
pub fn verify_lecs1(bundle: &[u8]) -> bool {
    crate::lecs1::verify_lecs1(bundle)
}

/// Blueprint §3.4 key helper → JSON `{"nk":"<hex>","owner_pk":"<hex>"}`.
#[wasm_bindgen]
pub fn derive_shielded_keys(seed_hex: &str, account: u32) -> Result<String, JsError> {
    crate::keys::derive_shielded_keys(seed_hex, account).map_err(to_js)
}

/// Blueprint §3.4 commitment helper → 32-byte LE `cm` hex.
#[wasm_bindgen]
pub fn note_cm(
    value_lem: u64,
    owner_pk_hex: &str,
    rho_hex: &str,
    rcm_hex: &str,
) -> Result<String, JsError> {
    crate::keys::note_cm(value_lem, owner_pk_hex, rho_hex, rcm_hex).map_err(to_js)
}

// ───────────────────────────── Phase 9B circuit v2 ─────────────────────────────
// Additive exports; every v1 export above is unchanged.

/// `"lec-shielded-prover-wasm/2 (K=2 v2, vk 0e246ab9…, pk 205fa4b3…)"`.
#[wasm_bindgen]
pub fn prover_version_v2() -> String {
    crate::pk_store_v2::prover_version_v2()
}

/// Compile-time SHA-256 pin of the compressed K = 2 v2 proving key.
#[wasm_bindgen]
pub fn pk_sha256_pin_v2() -> String {
    crate::pk_store_v2::pk_sha256_pin_v2()
}

/// Compile-time SHA-256 pin of the canonical uncompressed K = 2 v2 proving key.
#[wasm_bindgen]
pub fn pk_uncompressed_sha256_pin_v2() -> String {
    crate::pk_store_v2::pk_uncompressed_sha256_pin_v2()
}

/// Compile-time SHA-256 pin of the embedded `vk2_v2_shielded.bin`.
#[wasm_bindgen]
pub fn vk2_sha256_pin_v2() -> String {
    crate::pk_store_v2::vk2_sha256_pin_v2()
}

/// Exact compressed K = 2 v2 proving-key byte length (7,688,976).
#[wasm_bindgen]
pub fn pk_compressed_bytes_v2() -> u32 {
    crate::pk_store_v2::pk_compressed_bytes_v2()
}

/// Exact uncompressed K = 2 v2 proving-key byte length (15,377,904).
#[wasm_bindgen]
pub fn pk_uncompressed_bytes_v2() -> u32 {
    crate::pk_store_v2::pk_uncompressed_bytes_v2()
}

/// Hash the embedded `vk2_v2_shielded.bin` and compare with the pinned SHA-256.
#[wasm_bindgen]
pub fn verify_vk_pin_v2() -> Result<(), JsError> {
    crate::pk_store_v2::verify_vk_pin_v2().map_err(to_js)
}

/// Blueprint §5.6 `prover_init_pk_v2(kind, pk_bytes, compressed)` → JSON
/// `{"ok":true,"ms":…,"mode":"compressed"|"cache","bytes":…,"v":2}`.
#[wasm_bindgen]
pub fn prover_init_pk_v2(
    kind: u8,
    pk_bytes: &[u8],
    compressed: bool,
) -> Result<String, JsError> {
    crate::pk_store_v2::prover_init_pk_v2(kind, pk_bytes, compressed).map_err(to_js)
}

/// Blueprint §5.6 `prover_pk_uncompressed_v2(kind)` → 15,377,904 B for the Cache API.
#[wasm_bindgen]
pub fn prover_pk_uncompressed_v2(kind: u8) -> Result<Vec<u8>, JsError> {
    crate::pk_store_v2::prover_pk_uncompressed_v2(kind).map_err(to_js)
}

/// Blueprint §5.6 `prover_drop_pk_v2(kind)`.
#[wasm_bindgen]
pub fn prover_drop_pk_v2(kind: u8) {
    crate::pk_store_v2::prover_drop_pk_v2(kind);
}

/// Prove a canonical K = 2 `LECW2` witness (2,667 B) → canonical 484-byte `LECS2`
/// bundle (real CSPRNG v2 Groth16 proof, internally self-verified against `vk2_v2`).
#[wasm_bindgen]
pub fn prove_shielded_bundle_lecs2(witness_lecw2: &[u8]) -> Result<Vec<u8>, JsError> {
    crate::prove_shielded_bundle_lecs2(witness_lecw2).map_err(to_js)
}

/// Blueprint §5.6 alias of [`prove_shielded_bundle_lecs2`].
#[wasm_bindgen]
pub fn prove_lecs2(witness: &[u8]) -> Result<Vec<u8>, JsError> {
    crate::prove_lecs2(witness).map_err(to_js)
}

/// Local self-check of a `LECS2` K = 2 bundle against the embedded pinned `vk2_v2`
/// + v2 policy (domain 5,505,026, ext recompute, Σvb signed == amount, fee 0).
#[wasm_bindgen]
pub fn verify_lecs2(bundle: &[u8]) -> bool {
    crate::lecs2::verify_lecs2(bundle)
}

/// Blueprint §5.6 `derive_diversified_pk(nk_hex, d_hex)` → 32-byte LE hex of
/// `pk_d = Poseidon1(TAG_DIV = 0x07, [nk, d_fr])` (`d_hex` = 11-byte diversifier).
#[wasm_bindgen]
pub fn derive_diversified_pk(nk_hex: &str, d_hex: &str) -> Result<String, JsError> {
    crate::derive_diversified_pk(nk_hex, d_hex).map_err(to_js)
}

// ───────────────────────────── Phase 14B MASP v3 ─────────────────────────────
// Additive exports; every v1/v2 export above is unchanged. Slots: 0 = LECS3
// (ShieldedActionCircuitV3<2>), 1 = LECM3 (MintNoteCircuit).

/// `"lec-shielded-prover-wasm/3 (v3 K=2 vk 03d137e3…, mint vk 66cb9bee…, slots 0|1)"`.
#[wasm_bindgen]
pub fn prover_version_v3() -> String {
    crate::pk_store_v3::prover_version_v3()
}

/// Compile-time SHA-256 pin of the compressed v3 PK for `slot` (0 = v3, 1 = mint).
#[wasm_bindgen]
pub fn pk_v3_sha256_pin(slot: u8) -> Result<String, JsError> {
    crate::pk_store_v3::pk_v3_sha256_pin(slot).map_err(to_js)
}

/// Compile-time SHA-256 pin of the uncompressed v3 PK for `slot`.
#[wasm_bindgen]
pub fn pk_v3_uncompressed_sha256_pin(slot: u8) -> Result<String, JsError> {
    crate::pk_store_v3::pk_v3_uncompressed_sha256_pin(slot).map_err(to_js)
}

/// Compile-time SHA-256 pin of the embedded v3 VK for `slot`.
#[wasm_bindgen]
pub fn vk_v3_sha256_pin(slot: u8) -> Result<String, JsError> {
    crate::pk_store_v3::vk_v3_sha256_pin(slot).map_err(to_js)
}

/// Exact compressed PK byte length for `slot` (0 → 8,007,376, 1 → 368,880).
#[wasm_bindgen]
pub fn pk_v3_compressed_bytes(slot: u8) -> Result<u32, JsError> {
    crate::pk_store_v3::pk_v3_compressed_bytes(slot).map_err(to_js)
}

/// Exact uncompressed PK byte length for `slot` (0 → 16,014,704, 1 → 737,712).
#[wasm_bindgen]
pub fn pk_v3_uncompressed_bytes(slot: u8) -> Result<u32, JsError> {
    crate::pk_store_v3::pk_v3_uncompressed_bytes(slot).map_err(to_js)
}

/// Hash the embedded v3 VK for `slot` and compare with the pinned SHA-256.
#[wasm_bindgen]
pub fn verify_vk_pin_v3(slot: u8) -> Result<(), JsError> {
    crate::pk_store_v3::verify_vk_pin_v3(slot).map_err(to_js)
}

/// `prover_init_pk_v3(slot, pk_bytes, compressed)` → JSON
/// `{"ok":true,"ms":…,"mode":"compressed"|"cache","bytes":…,"v":3,"slot":…}`.
#[wasm_bindgen]
pub fn prover_init_pk_v3(
    slot: u8,
    pk_bytes: &[u8],
    compressed: bool,
) -> Result<String, JsError> {
    crate::pk_store_v3::prover_init_pk_v3(slot, pk_bytes, compressed).map_err(to_js)
}

/// `prover_pk_uncompressed_v3(slot)` → canonical uncompressed PK bytes for Cache API.
#[wasm_bindgen]
pub fn prover_pk_uncompressed_v3(slot: u8) -> Result<Vec<u8>, JsError> {
    crate::pk_store_v3::prover_pk_uncompressed_v3(slot).map_err(to_js)
}

/// `prover_drop_pk_v3(slot)` — drop the v3 proving key from Worker RAM.
#[wasm_bindgen]
pub fn prover_drop_pk_v3(slot: u8) {
    crate::pk_store_v3::prover_drop_pk_v3(slot);
}

/// Prove a canonical v3 witness (`LECW3` 2,795 B or `LECW3F` 2,859 B) → canonical
/// 420-byte `LECS3` bundle (real CSPRNG proof, self-verified against `vk2_v3`).
#[wasm_bindgen]
pub fn prove_lecs3(witness: &[u8]) -> Result<Vec<u8>, JsError> {
    crate::prove_lecs3(witness).map_err(to_js)
}

/// Prove a canonical `LEMW3` faucet voucher witness (368 B) → canonical 388-byte
/// `LECM3` bundle (real CSPRNG proof, self-verified against `vk_mint_v3`).
#[wasm_bindgen]
pub fn prove_lecm3(witness: &[u8]) -> Result<Vec<u8>, JsError> {
    crate::prove_lecm3(witness).map_err(to_js)
}

/// Local self-check of a `LECS3` bundle against the embedded pinned `vk2_v3` +
/// v3 policy.
#[wasm_bindgen]
pub fn verify_lecs3(bundle: &[u8]) -> bool {
    crate::lecs3::verify_lecs3(bundle)
}

/// Prove a generic `LEMW3` mint witness (368 B, arbitrary asset_id / pool_in /
/// auth_digest) → canonical 264-byte embedded `LECMA1` mint bundle (real CSPRNG
/// `MintNoteCircuit` proof, self-verified against `vk_mint_v3`).
#[wasm_bindgen]
pub fn prove_mint_note(witness: &[u8]) -> Result<Vec<u8>, JsError> {
    crate::prove_mint_note(witness).map_err(to_js)
}

/// Local self-check of a 264-byte embedded `LECMA1` mint bundle against the embedded
/// pinned `vk_mint_v3` (strict parse + 6 public inputs + Groth16 pairing check).
#[wasm_bindgen]
pub fn verify_mint_note(bundle: &[u8]) -> bool {
    crate::mint_note::verify_mint_note(bundle)
}

/// Local self-check of a `LECM3` faucet voucher bundle against the embedded pinned
/// `vk_mint_v3` + faucet policy for `genesis_hash_hex` (64 hex chars).
#[wasm_bindgen]
pub fn verify_lecm3(bundle: &[u8], genesis_hash_hex: &str) -> bool {
    match crate::lecm3::decode_genesis_hash_hex(genesis_hash_hex) {
        Ok(genesis) => crate::lecm3::verify_lecm3_with_genesis(bundle, &genesis),
        Err(_) => false,
    }
}
