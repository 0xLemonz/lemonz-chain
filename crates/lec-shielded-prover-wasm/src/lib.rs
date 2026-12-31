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
pub mod lecs1;
pub mod pk_store;
pub mod witness;

pub use error::ProverError;
pub use keys::{derive_shielded_keys, note_cm, SHIELDED_KEYS_INFO_LABEL};
pub use lecs1::{
    encode_lecs1_k2, parse_lecs1_k2, verify_lecs1, verify_lecs1_result, ParsedLecs1,
    LECS1_ACTION_BYTES, LECS1_DOMAIN_ID, LECS1_HEADER_BYTES, LECS1_K2_BYTES, LECS1_KIND_K2,
    LECS1_MAGIC, LECS1_PROOF_BYTES, LECS1_PUBLIC_INPUTS_K2, LECS1_TRAILER_BYTES,
    LECS1_WIRE_VERSION,
};
pub use pk_store::{
    decompress_and_serialize_pk, load_pk_uncompressed_unchecked, pk_is_loaded, pk_sha256_pin,
    pk_uncompressed_sha256_pin, prover_drop_pk, prover_init_pk, prover_pk_uncompressed,
    prover_version, sha256_hex, verify_vk_pin, vk2_sha256_pin, ProverPkHandle, PK2_BYTES,
    PK2_SHA256, PK2_UNCOMPRESSED_BYTES, PK2_UNCOMPRESSED_SHA256, SHIELDED_DOMAIN_ID, VK2_BYTES,
    VK2_SHA256,
};
pub use witness::{
    encode_lecw1_k2, parse_lecw1_k2, wipe_action_witness, wipe_fr, ParsedWitness,
    LECW1_ACTION_BYTES, LECW1_HEADER_BYTES, LECW1_K2_BYTES, LECW1_KIND_K2, LECW1_MAGIC,
    LECW1_VERSION,
};

use ark_bn254::Fr;
use ark_ff::Zero;
use lec_groth16_shielded::{
    fr_to_le_bytes, prove_bundle, serialize_proof, testnet_domain_id, ProveError,
    ShieldedActionCircuit,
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

#[cfg(target_arch = "wasm32")]
mod wasm_exports;
