//! # `lec-shielded-prover-wasm` — Phase 8B Wave 7C-2
//!
//! **Real client-side shielded prover** for the LEC BN254 Groth16
//! `ShieldedActionCircuit<K=2>` (33,671 constraints), compiled to
//! `wasm32-unknown-unknown` with `wasm-bindgen = "=0.2.108"`, single-threaded stable
//! Rust (runs inside a dedicated Web Worker; no `SharedArrayBuffer`).
//!
//! ## Pipeline
//!
//! ```text
//!  compressed pk2 (7,496,816 B, sha256 e7107e87…4cf877)
//!        │ decompress_and_serialize_pk()          ← pin check → Validate::Yes (~14.8 s wasm)
//!        ▼
//!  uncompressed pk2 (14,993,584 B, sha256 c3a0658a…da0a)  ──► Cache API frame
//!        │ load_pk_uncompressed_unchecked()       ← pin check → Compress::No/Validate::No (~53 ms wasm)
//!        ▼
//!  Worker-RAM ProvingKey<Bn254>  (thread_local ProverPkHandle)
//!        │ prove_shielded_bundle_lecs1(lecw1)     ← LECW1 witness (2,555 B) → real CSPRNG prove
//!        ▼
//!  canonical 404-byte LECS1 bundle  ──► POST /v1/submit (Content-Type: application/lecs1)
//! ```
//!
//! ## Pinned artifacts (compile-time constants)
//!
//! | artifact | bytes | SHA-256 |
//! |---|---|---|
//! | `pk2_shielded_compressed.bin` | 7,496,816 | `e7107e874cc0e02bfab63bc7450a7fb7e704290343dc6951d7358e31e94cf877` |
//! | `pk2_shielded_uncompressed.bin` | 14,993,584 | `c3a0658a5f5dc8297a64b4cac531549ce46bede99876209e8f30c776ac09da0a` |
//! | `vk2_shielded.bin` (embedded) | 552 | `7fb92c5dcfbf6657d96036c28fd5aee784115a0a827a439d43b601c91a02832f` |
//!
//! ⚠️ **Single-party testnet setup (NOT mainnet MPC ceremony)** — the setup seed is
//! public (see `lec-groth16-shielded::DEV_SETUP_BANNER`).
//!
//! ## CSPRNG
//!
//! Production proving ([`prove_shielded_bundle_lecs1`] / `prove_lecs1`) draws the
//! Groth16 `r, s` randomness from the platform CSPRNG via `getrandom` (WebCrypto
//! `crypto.getRandomValues` on wasm32, `getrandom(2)` natively). There is **no**
//! seeded/`prove_bundle_seeded` export in this crate — deterministic proving stays a
//! test-only helper inside `lec-groth16-shielded`. Two proofs of the same witness
//! therefore differ (see `tests/native.rs`).
//!
//! ## Secret handling
//!
//! * The `LECW1` witness bytes are copied once into an owned buffer inside
//!   [`prove_shielded_bundle_lecs1`], zeroized right after parsing, and every parsed
//!   private field is overwritten with volatile zero stores after proving
//!   (`witness::wipe_fr` / `ParsedWitness::wipe`).
//! * Best-effort note: the circuit copies synthesized by `ark-groth16` live in wasm
//!   linear memory owned by the Web Worker; killing the Worker (`worker.terminate()`)
//!   reclaims all of it. This crate never writes witness material to any log/error
//!   (error details only carry field labels + public lengths).

pub mod error;
pub mod keys;
pub mod lecm3;
pub mod lecs1;
pub mod mint_note;
pub mod lecs2;
pub mod lecs3;
pub mod pk_store;
pub mod pk_store_v2;
pub mod pk_store_v3;
pub mod witness;
pub mod witness_v2;

pub use error::ProverError;
pub use keys::{derive_shielded_keys, note_cm, SHIELDED_KEYS_INFO_LABEL};
pub use lecs1::{
    encode_lecs1_k2, parse_lecs1_k2, verify_lecs1, verify_lecs1_result, ParsedLecs1,
    LECS1_ACTION_BYTES, LECS1_DOMAIN_ID, LECS1_HEADER_BYTES, LECS1_K2_BYTES, LECS1_KIND_K2,
    LECS1_MAGIC, LECS1_PROOF_BYTES, LECS1_PUBLIC_INPUTS_K2, LECS1_TRAILER_BYTES,
    LECS1_WIRE_VERSION,
};
pub use lecs2::{
    check_lecs2_policy, compute_lecs2_txid, encode_lecs2, encode_lecs2_k2, parse_lecs2,
    parse_lecs2_k2, spend_nullifiers, verify_lecs2, verify_lecs2_result, ParsedLecs2,
    LECS2_ACTION_BYTES, LECS2_EXIT_META_BYTES, LECS2_HEADER_BYTES, LECS2_K2_BYTES, LECS2_K8_BYTES,
    LECS2_MAGIC, LECS2_MAX_BUNDLE_BYTES, LECS2_MAX_SUPPLY_LEM, LECS2_PROOF_BYTES,
    LECS2_PUBLIC_INPUTS_K2, LECS2_TRAILER_BYTES, LECS2_TXID_DOMAIN, LECS2_WIRE_VERSION,
};
pub use pk_store::{
    decompress_and_serialize_pk, load_pk_uncompressed_unchecked, pk_is_loaded, pk_sha256_pin,
    pk_uncompressed_sha256_pin, prover_drop_pk, prover_init_pk, prover_pk_uncompressed,
    prover_version, sha256_hex, verify_vk_pin, vk2_sha256_pin, ProverPkHandle, PK2_BYTES,
    PK2_SHA256, PK2_UNCOMPRESSED_BYTES, PK2_UNCOMPRESSED_SHA256, SHIELDED_DOMAIN_ID, VK2_BYTES,
    VK2_SHA256,
};
pub use pk_store_v2::{
    load_pk_uncompressed_unchecked_v2, pk_compressed_bytes_v2, pk_is_loaded_v2, pk_sha256_pin_v2,
    pk_uncompressed_bytes_v2, pk_uncompressed_sha256_pin_v2, prover_drop_pk_v2, prover_init_pk_v2,
    prover_pk_uncompressed_v2, prover_version_v2, verify_vk_pin_v2, vk2_sha256_pin_v2,
    ProverPkHandleV2, PK2_V2_BYTES, PK2_V2_SHA256, PK2_V2_UNCOMPRESSED_BYTES,
    PK2_V2_UNCOMPRESSED_SHA256, SHIELDED_V2_DOMAIN_ID, VK2_V2_BYTES, VK2_V2_SHA256,
};
pub use witness::{
    encode_lecw1_k2, parse_lecw1_k2, wipe_action_witness, wipe_fr, ParsedWitness,
    LECW1_ACTION_BYTES, LECW1_HEADER_BYTES, LECW1_K2_BYTES, LECW1_KIND_K2, LECW1_MAGIC,
    LECW1_VERSION,
};
pub use witness_v2::{
    encode_lecw2_k2, parse_lecw2_k2, wipe_action_witness_v2, ParsedWitnessV2,
    LECW2_ACTION_BYTES, LECW2_HEADER_BYTES, LECW2_K2_BYTES, LECW2_KIND_K2, LECW2_MAGIC,
    LECW2_VERSION,
};
pub use mint_note::{
    encode_mint_note, parse_mint_note, verify_mint_note, verify_mint_note_result, ParsedMintNote,
    LECS3_MAX_SUPPLY_LEM, MINT_NOTE_BYTES,
};
pub use lecm3::{
    check_lecm3_faucet_policy, compute_lecm3_txid, decode_genesis_hash_hex, encode_lecm3, parse_lecm3,
    parse_lecm3_faucet, verify_lecm3_result, verify_lecm3_with_genesis, voucher_sign_message_v3,
    ParsedLecm3, LECM3_BYTES, LECM3_FAUCET_DRIP_LEM, LECM3_MAGIC, LECM3_PUBLIC_INPUTS,
};
pub use lecs3::{
    check_lecs3_policy, classify_lecs3, compute_lecs3_txid, encode_lecs3, encode_lecs3_k2,
    parse_lecs3, parse_lecs3_k2, parse_lecs3_k2_any_shape, verify_lecs3, verify_lecs3_result,
    Lecs3Kind, ParsedLecs3, LECS3_K2_BYTES, LECS3_PUBLIC_INPUTS_K2,
};
pub use pk_store_v3::{
    load_pk_uncompressed_unchecked_v3, pk_is_loaded_v3, pk_v3_compressed_bytes,
    pk_v3_sha256_pin, pk_v3_uncompressed_bytes, pk_v3_uncompressed_sha256_pin, prover_drop_pk_v3,
    prover_init_pk_v3, prover_pk_uncompressed_v3, prover_version_v3, verify_vk_pin_v3,
    vk_v3_sha256_pin, SLOT_MINT, SLOT_V3, V3_SLOTS, VK2_V3_BYTES, VK2_V3_SHA256,
    VK_MINT_V3_BYTES, VK_MINT_V3_SHA256, PK2_V3_BYTES, PK2_V3_SHA256, PK2_V3_UNCOMPRESSED_BYTES,
    PK2_V3_UNCOMPRESSED_SHA256, PK_MINT_V3_BYTES, PK_MINT_V3_SHA256,
    PK_MINT_V3_UNCOMPRESSED_BYTES, PK_MINT_V3_UNCOMPRESSED_SHA256, SHIELDED_MINT_V3_DOMAIN_ID,
    SHIELDED_V3_DOMAIN_ID,
};

use ark_bn254::Fr;
use ark_ff::{PrimeField, Zero};
use lec_groth16_shielded::v2::circuit::{domain_id_v2, ExtWitness, ShieldedActionCircuitV2};
use lec_groth16_shielded::v2::prover::{
    ext_data_hash_for_bundle_v2, prove_bundle_v2, ACTION_KIND_SHIELDED_TRANSFER,
    ACTION_KIND_UNSHIELD,
};
use lec_groth16_shielded::v3::circuit::{domain_id_v3, ExtWitnessV3, ShieldedActionCircuitV3};
use lec_groth16_shielded::v3::ext::{compute_mint_ext_hash_v3, voucher_digest_v3, SHIELDED_FAUCET_DRIP_LEM};
use lec_groth16_shielded::v3::mint::{domain_id_mint, MintNoteCircuit};
use lec_groth16_shielded::v3::prover::{prove_bundle_v3, prove_mint_v3};
use lec_groth16_shielded::v3::{parse_lecw3_any, parse_lemw3, wipe_action_witness_v3, wipe_fr_v3};
use lec_groth16_shielded::{
    fr_to_le_bytes, hash_diversified_pk, parse_public_input, prove_bundle, serialize_proof,
    testnet_domain_id, ProveError, ShieldedActionCircuit,
};
use zeroize::Zeroize;

/// Monotonic-ish millisecond clock: `Date.now()` on wasm, `Instant` natively.
#[cfg(target_arch = "wasm32")]
pub(crate) fn now_ms() -> f64 {
    js_sys::Date::now()
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn now_ms() -> f64 {
    use std::cell::Cell;
    thread_local! {
        static T0: Cell<Option<std::time::Instant>> = const { Cell::new(None) };
    }
    T0.with(|t| {
        let start = t.get().unwrap_or_else(|| {
            let now = std::time::Instant::now();
            t.set(Some(now));
            now
        });
        start.elapsed().as_secs_f64() * 1000.0
    })
}

/// Platform CSPRNG (`crypto.getRandomValues` on wasm, OS RNG natively) as a
/// `rand` 0.8 `RngCore + CryptoRng` — **never** a fixed seed.
struct OsCsprng;

impl rand::RngCore for OsCsprng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if let Err(e) = getrandom::getrandom(dest) {
            // The public entry point pre-flights the CSPRNG and returns
            // `E-1113 RNG_UNAVAILABLE` instead of reaching this trap.
            panic!("OS/WebCrypto CSPRNG unavailable: {e}");
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        getrandom::getrandom(dest).map_err(rand::Error::from)
    }
}

impl rand::CryptoRng for OsCsprng {}

/// Pre-flight the CSPRNG so a broken RNG fails closed with `E-1113 RNG_UNAVAILABLE`
/// (before ark-groth16 would hit a `fill_bytes` trap).
fn preflight_csprng() -> Result<(), ProverError> {
    let mut probe = [0u8; 32];
    getrandom::getrandom(&mut probe).map_err(|e| {
        ProverError::new("E-1113", "RNG_UNAVAILABLE", format!("platform CSPRNG failed: {e}"))
    })?;
    probe.zeroize();
    Ok(())
}

/// Returns the domain id bound into every K = 2 proof (`5,505,025`).
pub fn domain_id() -> u64 {
    SHIELDED_DOMAIN_ID
}

/// **Prove a canonical K = 2 `LECW1` witness** (2,555 B) into a **canonical 404-byte
/// `LECS1` bundle** ready for `POST /v1/submit` (`Content-Type: application/lecs1`).
///
/// Steps (all fail-closed):
/// 1. embedded `vk2` pin + platform CSPRNG pre-flight;
/// 2. copy the witness bytes into an owned buffer, parse the strict `LECW1` K = 2
///    layout ([`parse_lecw1_k2`]) and zeroize the buffer immediately;
/// 3. require `Σ value_balance mod q == fee_lem` (`E-1113 VALUE_BALANCE`);
/// 4. build `ShieldedActionCircuit::<2>` for the testnet domain id;
/// 5. prove with [`prove_bundle`] (satisfaction-checked) and real CSPRNG randomness;
/// 6. wipe all private witness fields (parsed copy + circuit copy);
/// 7. encode `LECS1` ([`encode_lecs1_k2`]) and self-verify it against the embedded
///    pinned `vk2` + policy ([`verify_lecs1`]).
///
/// Errors: `E-1109 PK_NOT_INITIALIZED`, `E-1109 VK_PIN_MISMATCH`,
/// `E-1113 WITNESS_INVALID`, `E-1113 VALUE_BALANCE`, `E-1113 UNSATISFIABLE`,
/// `E-1113 RNG_UNAVAILABLE`, `E-1113 PROOF_INVALID` (self-check).
pub fn prove_shielded_bundle_lecs1(witness_lecw1: &[u8]) -> Result<Vec<u8>, ProverError> {
    verify_vk_pin()?;
    preflight_csprng()?;

    // Own copy so the secret witness bytes can be wiped deterministically.
    let mut raw = witness_lecw1.to_vec();
    let parsed_result = parse_lecw1_k2(&raw);
    raw.zeroize();
    let mut parsed = parsed_result?;

    // Σ value_balance mod q == fee_lem (same rule as `checkShieldedPolicy`).
    let mut sum = Fr::zero();
    for action in parsed.actions.iter() {
        sum += action.value_balance;
    }
    if sum != Fr::from(parsed.fee_lem) {
        parsed.wipe();
        return Err(ProverError::new(
            "E-1113",
            "VALUE_BALANCE",
            "Σ value_balance mod q != fee_lem",
        ));
    }

    let fee_lem = parsed.fee_lem;
    let mut circuit = ShieldedActionCircuit::<2>::new(
        testnet_domain_id(),
        vec![parsed.actions[0].clone(), parsed.actions[1].clone()],
    );
    // The parsed copy is no longer needed; wipe it before the expensive prove.
    parsed.wipe();

    let mut rng = OsCsprng;
    let prove_result = pk_store::with_pk2(|pk| {
        prove_bundle::<2>(pk, &circuit, &mut rng).map_err(|e| match e {
            ProveError::Unsatisfiable => ProverError::new(
                "E-1113",
                "UNSATISFIABLE",
                "witness does not satisfy ShieldedActionCircuit<2> (constraint check failed)",
            ),
            ProveError::Synthesis(s) => {
                ProverError::new("E-1113", "UNSATISFIABLE", format!("witness synthesis failed: {s}"))
            }
        })
    });
    let proof = prove_result?;
    let public_inputs = circuit.public_inputs();
    for action in circuit.actions.iter_mut() {
        wipe_action_witness(action);
    }

    let mut proof_bytes = serialize_proof(&proof);
    if proof_bytes.len() != LECS1_PROOF_BYTES {
        return Err(ProverError::new(
            "E-1113",
            "UNSATISFIABLE",
            format!("proof serialized to {} B, expected 128 B", proof_bytes.len()),
        ));
    }
    let bundle = encode_lecs1_k2(fee_lem, &proof_bytes, &public_inputs);
    proof_bytes.zeroize();
    let bundle = bundle?;
    if !verify_lecs1(&bundle) {
        return Err(ProverError::new(
            "E-1113",
            "PROOF_INVALID",
            "generated LECS1 bundle failed the local self-check against the pinned vk2",
        ));
    }
    Ok(bundle)
}

/// Serialize the public inputs (`1 + 4*K` words) to `32 * 9` LE bytes (helper for
/// tests / WC bridge; not exported to JS).
pub fn public_inputs_bytes(public_inputs: &[Fr]) -> Vec<u8> {
    let mut out = Vec::with_capacity(public_inputs.len() * 32);
    for input in public_inputs {
        out.extend_from_slice(&fr_to_le_bytes(input));
    }
    out
}

/// **Prove a canonical K = 2 `LECW2` witness** (2,667 B) into a **canonical 484-byte
/// `LECS2` bundle** ready for `POST /v1/submit` (`Content-Type: application/lecs2` for
/// z→z or `application/lecunshield2` for an exit / Unshield).
///
/// Steps (all fail-closed):
/// 1. embedded `vk2_v2` pin + platform CSPRNG pre-flight;
/// 2. copy the witness bytes into an owned buffer, parse the strict `LECW2` K = 2
///    layout (`E-1113 WITNESS_INVALID / FEE_NONZERO / VALUE_BALANCE`) and zeroize;
/// 3. derive `action_kind` (`amount > 0 ? 0x01 : 0x00`) and the canonical
///    `ext_data_hash = SHA-256("LEC_EXT_DATA_V2" ‖ fields) & (2^253 − 1)`;
/// 4. build `ShieldedActionCircuitV2::<2>` at `domain_id_v2()` (5,505,026);
/// 5. prove with [`prove_bundle_v2`] (satisfaction-checked) and real CSPRNG randomness;
/// 6. wipe all private witness fields (parsed copy + circuit copy);
/// 7. encode `LECS2` ([`lecs2::encode_lecs2_k2`]) and self-verify it against the
///    embedded pinned `vk2_v2` + v2 policy ([`lecs2::verify_lecs2`]).
///
/// Errors: `E-1109 PK_NOT_INITIALIZED`, `E-1109 VK_PIN_MISMATCH`,
/// `E-1113 WITNESS_INVALID / FEE_NONZERO / VALUE_BALANCE / UNSATISFIABLE /
/// RNG_UNAVAILABLE / PROOF_INVALID`.
pub fn prove_shielded_bundle_lecs2(witness_lecw2: &[u8]) -> Result<Vec<u8>, ProverError> {
    verify_vk_pin_v2()?;
    preflight_csprng()?;

    let mut raw = witness_lecw2.to_vec();
    let parsed_result = witness_v2::parse_lecw2_k2(&raw);
    raw.zeroize();
    let mut parsed = parsed_result?;

    let fee_lem = parsed.fee_lem;
    let unshield_amount_lem = parsed.unshield_amount_lem;
    let deadline_height = parsed.deadline_height;
    let recipient_pkh_32 = parsed.recipient_pkh_32;
    let action_kind = parsed.action_kind();
    debug_assert_eq!(
        action_kind,
        if unshield_amount_lem > 0 {
            ACTION_KIND_UNSHIELD
        } else {
            ACTION_KIND_SHIELDED_TRANSFER
        }
    );
    let ext_data_hash = ext_data_hash_for_bundle_v2(
        unshield_amount_lem,
        fee_lem,
        deadline_height,
        &recipient_pkh_32,
    );
    let mut circuit = ShieldedActionCircuitV2::<2>::new(
        domain_id_v2(),
        parsed.actions.to_vec(),
        ExtWitness::new(ext_data_hash),
    );
    // wipe the parsed copy now; the circuit owns its own copy (wiped after proving)
    parsed.wipe();

    let mut rng = OsCsprng;
    let prove_result = pk_store_v2::with_pk2_v2(|pk| {
        prove_bundle_v2::<2>(pk, &circuit, &mut rng).map_err(|e| match e {
            ProveError::Unsatisfiable => ProverError::new(
                "E-1113",
                "UNSATISFIABLE",
                "witness does not satisfy ShieldedActionCircuitV2<2> (constraint check failed)",
            ),
            ProveError::Synthesis(s) => {
                ProverError::new("E-1113", "UNSATISFIABLE", format!("witness synthesis failed: {s}"))
            }
        })
    });
    let proof = prove_result?;
    let public_inputs = circuit.public_inputs();
    for action in circuit.actions.iter_mut() {
        wipe_action_witness_v2(action);
    }

    let mut proof_bytes = serialize_proof(&proof);
    if proof_bytes.len() != 128 {
        return Err(ProverError::new(
            "E-1113",
            "UNSATISFIABLE",
            format!("proof serialized to {} B, expected 128 B", proof_bytes.len()),
        ));
    }
    let bundle_result = lecs2::encode_lecs2_k2(
        fee_lem,
        &proof_bytes,
        &public_inputs,
        &recipient_pkh_32,
        unshield_amount_lem,
        deadline_height,
    );
    proof_bytes.zeroize();
    let bundle = bundle_result?;
    if !lecs2::verify_lecs2(&bundle) {
        return Err(ProverError::new(
            "E-1113",
            "PROOF_INVALID",
            "generated LECS2 bundle failed the local self-check against the pinned vk2_v2",
        ));
    }
    Ok(bundle)
}

/// Blueprint §5.6 alias of [`prove_shielded_bundle_lecs2`].
pub fn prove_lecs2(witness: &[u8]) -> Result<Vec<u8>, ProverError> {
    prove_shielded_bundle_lecs2(witness)
}

/// **Prove a canonical v3 action witness** (`LECW3` 2,795 B for TRANSFER / BURN, or
/// the additive `LECW3F` 2,859 B for the 5 LEC FEE_BURN) into a **canonical 420-byte
/// `LECS3` bundle** (real CSPRNG Groth16 proof, self-verified against `vk2_v3`).
///
/// * TRANSFER (`pool_out = 0`): hidden asset, constant null `ext_data_hash_v3`.
/// * BURN (`pool_out > 0`): `ext = ext_data_hash_v3(0x01, asset_id, pool_out, 0, deadline)`.
/// * FEE_BURN (`LECW3F`): `ext = feeExt(create_digest, created_asset_id, icon_sha256)`.
///
/// Errors: `E-1109 PK_NOT_INITIALIZED / VK_PIN_MISMATCH`, `E-1113 WITNESS_INVALID /
/// FEE_NONZERO / VALUE_BALANCE / ASSET_MISMATCH / ASSET_ID_INVALID / UNSATISFIABLE /
/// RNG_UNAVAILABLE / PROOF_INVALID`.
pub fn prove_lecs3(witness: &[u8]) -> Result<Vec<u8>, ProverError> {
    pk_store_v3::verify_vk_pin_v3(pk_store_v3::SLOT_V3)?;
    preflight_csprng()?;

    let mut raw = witness.to_vec();
    let parsed_result = parse_lecw3_any(&raw);
    raw.zeroize();
    let mut parsed = parsed_result
        .map_err(|e| ProverError::new("E-1113", e.kind, e.detail))?;

    let fee_lem = parsed.fee_lem;
    let deadline_height = parsed.deadline_height;
    let asset_id = parsed.asset_id;
    let pool_out = parsed.pool_out;
    let mut circuit = ShieldedActionCircuitV3::<2>::new(
        domain_id_v3(),
        parsed.actions.to_vec(),
        parsed.boundary_asset_tag,
        Fr::from(pool_out),
        ExtWitnessV3::new(parsed.ext_data_hash),
        parsed.asset_common,
    );
    parsed.wipe();

    let mut rng = OsCsprng;
    let proof = pk_store_v3::with_pk_v3(pk_store_v3::SLOT_V3, |pk| {
        prove_bundle_v3::<2>(pk, &circuit, &mut rng).map_err(|e| match e {
            ProveError::Unsatisfiable => ProverError::new(
                "E-1113",
                "UNSATISFIABLE",
                "witness does not satisfy ShieldedActionCircuitV3<2> (constraint check failed)",
            ),
            ProveError::Synthesis(s) => {
                ProverError::new("E-1113", "UNSATISFIABLE", format!("witness synthesis failed: {s}"))
            }
        })
    })?;
    let public_inputs = circuit.public_inputs();
    for action in circuit.actions.iter_mut() {
        wipe_action_witness_v3(action);
    }

    let mut proof_bytes = serialize_proof(&proof);
    if proof_bytes.len() != 128 {
        return Err(ProverError::new(
            "E-1113",
            "UNSATISFIABLE",
            format!("proof serialized to {} B, expected 128 B", proof_bytes.len()),
        ));
    }
    let bundle_result = lecs3::encode_lecs3_k2(
        fee_lem,
        &proof_bytes,
        &public_inputs,
        &asset_id,
        deadline_height,
    );
    proof_bytes.zeroize();
    let bundle = bundle_result?;
    if !lecs3::verify_lecs3(&bundle) {
        return Err(ProverError::new(
            "E-1113",
            "PROOF_INVALID",
            "generated LECS3 bundle failed the local self-check against the pinned vk2_v3",
        ));
    }
    Ok(bundle)
}

/// **Prove a canonical `LEMW3` faucet-voucher mint witness** (368 B) into a
/// **canonical 388-byte `LECM3` bundle** (real CSPRNG `MintNoteCircuit` proof,
/// self-verified against the embedded pinned `vk_mint_v3`).
///
/// The witness must satisfy the faucet voucher shape: `asset_id == 0^32`,
/// `pool_in == 1,000,000,000`, and `auth_digest == voucher_digest_v3(genesis_hash,
/// nonce, pool_in, expiry_height)`.
pub fn prove_lecm3(witness: &[u8]) -> Result<Vec<u8>, ProverError> {
    pk_store_v3::verify_vk_pin_v3(pk_store_v3::SLOT_MINT)?;
    preflight_csprng()?;

    let mut raw = witness.to_vec();
    let parsed_result = parse_lemw3(&raw);
    raw.zeroize();
    let mut parsed = parsed_result
        .map_err(|e| ProverError::new("E-1113", e.kind, e.detail))?;

    if parsed.asset_id.iter().any(|&b| b != 0) {
        parsed.wipe();
        return Err(ProverError::new(
            "E-1113",
            "ASSET_ID_INVALID",
            "faucet LECM3 requires asset_id == 0^32 (native LEC)",
        ));
    }
    if parsed.pool_in != SHIELDED_FAUCET_DRIP_LEM {
        parsed.wipe();
        return Err(ProverError::new(
            "E-1113",
            "VALUE_BALANCE",
            format!(
                "faucet LECM3 requires pool_in == {SHIELDED_FAUCET_DRIP_LEM}, got {}",
                parsed.pool_in
            ),
        ));
    }
    let expected_voucher = voucher_digest_v3(
        &parsed.genesis_hash,
        parsed.nonce,
        parsed.pool_in,
        parsed.expiry_height,
    );
    if parsed.auth_digest != expected_voucher {
        parsed.wipe();
        return Err(ProverError::new(
            "E-1113",
            "WITNESS_INVALID",
            "auth_digest != voucher_digest_v3(genesis_hash, nonce, pool_in, expiry_height)",
        ));
    }
    let ext = compute_mint_ext_hash_v3(
        &parsed.genesis_hash,
        &parsed.auth_digest,
        &parsed.asset_id,
        parsed.pool_in,
    );
    let pool_in = parsed.pool_in;
    let nonce = parsed.nonce;
    let expiry_height = parsed.expiry_height;
    let faucet_pk = parsed.faucet_pk;
    let voucher_sig = parsed.voucher_sig;
    let genesis_hash = parsed.genesis_hash;
    let mut circuit = MintNoteCircuit::new(
        domain_id_mint(),
        Fr::zero(),
        Fr::from(pool_in),
        ext,
        Fr::zero(),
        parsed.outputs.clone(),
    );
    parsed.wipe();

    let mut rng = OsCsprng;
    let proof = pk_store_v3::with_pk_v3(pk_store_v3::SLOT_MINT, |pk| {
        prove_mint_v3(pk, &circuit, &mut rng).map_err(|e| match e {
            ProveError::Unsatisfiable => ProverError::new(
                "E-1113",
                "UNSATISFIABLE",
                "witness does not satisfy MintNoteCircuit (constraint check failed)",
            ),
            ProveError::Synthesis(s) => {
                ProverError::new("E-1113", "UNSATISFIABLE", format!("witness synthesis failed: {s}"))
            }
        })
    })?;
    let public_inputs = circuit.public_inputs();
    for out in circuit.outputs.iter_mut() {
        wipe_fr_v3(&mut out.value);
        wipe_fr_v3(&mut out.owner_pk);
        wipe_fr_v3(&mut out.rcm);
    }

    let mut proof_bytes = serialize_proof(&proof);
    if proof_bytes.len() != 128 {
        return Err(ProverError::new(
            "E-1113",
            "UNSATISFIABLE",
            format!("proof serialized to {} B, expected 128 B", proof_bytes.len()),
        ));
    }
    let bundle_result = lecm3::encode_lecm3(
        &proof_bytes,
        &public_inputs,
        nonce,
        expiry_height,
        &faucet_pk,
        &voucher_sig,
    );
    proof_bytes.zeroize();
    let bundle = bundle_result.map_err(|e| ProverError::new("E-1113", e.kind, e.detail))?;
    if !lecm3::verify_lecm3_with_genesis(&bundle, &genesis_hash) {
        return Err(ProverError::new(
            "E-1113",
            "PROOF_INVALID",
            "generated LECM3 bundle failed the local self-check against the pinned vk_mint_v3",
        ));
    }
    Ok(bundle)
}

/// **Prove a generic `MintNoteCircuit` mint witness** (`LEMW3` 368 B, any canonical
/// `asset_id` — including private tokens — any `pool_in > 0`, arbitrary
/// `auth_digest`) into a **canonical 264-byte embedded `LECMA1` mint bundle**
/// (`pool_in | proof | cm_out_0 | cm_out_1 | asset_id | ext_data_hash`), using the
/// **same pinned** `pk_mint_v3_compressed.bin` (`c1544699…`) / `vk_mint_v3`
/// (`66cb9bee…b30f`) as the faucet `prove_lecm3` path.
///
/// Unlike [`prove_lecm3`] (faucet voucher policy only: `asset_id == 0^32`,
/// `pool_in == 1,000,000,000`), this proves arbitrary token mints: the public
/// `ext_data_hash` is `ext_mint(genesis_hash, auth_digest, asset_id, pool_in)`.
/// Every private output witness is wiped right after proving, and the generated
/// bundle is self-verified against the embedded `vk_mint_v3` before returning.
///
/// Errors: `E-1109 PK_NOT_INITIALIZED / VK_PIN_MISMATCH`, `E-1113 WITNESS_INVALID /
/// VALUE_BALANCE / UNSATISFIABLE / RNG_UNAVAILABLE / PROOF_INVALID`.
pub fn prove_mint_note(witness: &[u8]) -> Result<Vec<u8>, ProverError> {
    pk_store_v3::verify_vk_pin_v3(pk_store_v3::SLOT_MINT)?;
    preflight_csprng()?;

    let mut raw = witness.to_vec();
    let parsed_result = parse_lemw3(&raw);
    raw.zeroize();
    let mut parsed = parsed_result
        .map_err(|e| ProverError::new("E-1113", e.kind, e.detail))?;

    let pool_in = parsed.pool_in;
    let asset_id = parsed.asset_id;
    let asset_tag = parsed.asset_tag;
    let ext = compute_mint_ext_hash_v3(
        &parsed.genesis_hash,
        &parsed.auth_digest,
        &parsed.asset_id,
        parsed.pool_in,
    );
    let outputs = parsed.outputs.clone();
    parsed.wipe();

    let mut circuit = MintNoteCircuit::new(
        domain_id_mint(),
        asset_tag,
        Fr::from(pool_in),
        ext,
        asset_tag,
        outputs,
    );

    let mut rng = OsCsprng;
    let proof = pk_store_v3::with_pk_v3(pk_store_v3::SLOT_MINT, |pk| {
        prove_mint_v3(pk, &circuit, &mut rng).map_err(|e| match e {
            ProveError::Unsatisfiable => ProverError::new(
                "E-1113",
                "UNSATISFIABLE",
                "witness does not satisfy MintNoteCircuit (constraint check failed)",
            ),
            ProveError::Synthesis(s) => {
                ProverError::new("E-1113", "UNSATISFIABLE", format!("witness synthesis failed: {s}"))
            }
        })
    })?;
    let public_inputs = circuit.public_inputs();
    if public_inputs.len() != 6 {
        return Err(ProverError::new(
            "E-1113",
            "UNSATISFIABLE",
            format!(
                "MintNoteCircuit produced {} public inputs, expected 6",
                public_inputs.len()
            ),
        ));
    }
    let cm_out_0 = circuit.cm_out[0];
    let cm_out_1 = circuit.cm_out[1];
    for out in circuit.outputs.iter_mut() {
        wipe_fr_v3(&mut out.value);
        wipe_fr_v3(&mut out.owner_pk);
        wipe_fr_v3(&mut out.rcm);
    }

    let mut proof_bytes = serialize_proof(&proof);
    if proof_bytes.len() != 128 {
        return Err(ProverError::new(
            "E-1113",
            "UNSATISFIABLE",
            format!("proof serialized to {} B, expected 128 B", proof_bytes.len()),
        ));
    }
    let bundle_result = mint_note::encode_mint_note(
        pool_in,
        &proof_bytes,
        &cm_out_0,
        &cm_out_1,
        &asset_id,
        &ext,
    );
    proof_bytes.zeroize();
    let bundle = bundle_result?;
    if !mint_note::verify_mint_note(&bundle) {
        return Err(ProverError::new(
            "E-1113",
            "PROOF_INVALID",
            "generated embedded mint bundle failed the local self-check against the pinned vk_mint_v3",
        ));
    }
    Ok(bundle)
}

fn decode_hex_arg(input: &str, what: &str) -> Result<Vec<u8>, ProverError> {
    let s = input.trim();
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    hex::decode(s).map_err(|e| {
        ProverError::new("E-1113", "WITNESS_INVALID", format!("{what}: invalid hex ({e})"))
    })
}

/// `derive_diversified_pk(nk_hex, d_hex)` → 32-byte LE hex of
/// `pk_d = Poseidon1(TAG_DIV = 0x07, [nk, d_fr])` (blueprint D-17 / §4.1).
///
/// * `nk_hex`: 32-byte canonical `Fr` LE hex (64 hex chars).
/// * `d_hex`: the **11-byte** diversifier `d_i` (22 hex chars) → `d_fr = int_le(d_i)`;
///   a 32-byte canonical `Fr` hex is also accepted verbatim. `d == 0` is rejected.
pub fn derive_diversified_pk(nk_hex: &str, d_hex: &str) -> Result<String, ProverError> {
    let nk_bytes = decode_hex_arg(nk_hex, "nk_hex")?;
    if nk_bytes.len() != 32 {
        return Err(ProverError::new(
            "E-1113",
            "WITNESS_INVALID",
            format!("nk_hex: expected 32 bytes, got {}", nk_bytes.len()),
        ));
    }
    let nk = parse_public_input(&nk_bytes).ok_or_else(|| {
        ProverError::new("E-1113", "WITNESS_INVALID", "nk_hex: not a canonical BN254 Fr (< q)")
    })?;
    let d_bytes = decode_hex_arg(d_hex, "d_hex")?;
    let d = match d_bytes.len() {
        11 => {
            let mut limbs = [0u64; 4];
            for (i, b) in d_bytes.iter().enumerate() {
                limbs[i / 8] |= (*b as u64) << (8 * (i % 8));
            }
            Fr::from_bigint(ark_ff::BigInteger256::new(limbs)).ok_or_else(|| {
                ProverError::new("E-1113", "WITNESS_INVALID", "d_hex: invalid 11-byte diversifier")
            })?
        }
        32 => parse_public_input(&d_bytes).ok_or_else(|| {
            ProverError::new("E-1113", "WITNESS_INVALID", "d_hex: not a canonical BN254 Fr (< q)")
        })?,
        other => {
            return Err(ProverError::new(
                "E-1113",
                "WITNESS_INVALID",
                format!("d_hex: expected 11 bytes (22 hex) or 32 bytes (64 hex), got {other} bytes"),
            ));
        }
    };
    if d.is_zero() {
        return Err(ProverError::new(
            "E-1113",
            "WITNESS_INVALID",
            "d_hex: diversifier must be non-zero",
        ));
    }
    let pk_d = hash_diversified_pk(nk, d);
    Ok(hex::encode(fr_to_le_bytes(&pk_d)))
}

#[cfg(target_arch = "wasm32")]
mod wasm_exports;
