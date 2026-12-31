//! **`lec-groth16-gate-v2`** — Phase 9B standalone bundle-level gate for **`LECS2`**
//! (circuit v2), compiled to `lec_groth16_gate_v2.wasm` alongside the untouched v1
//! `lec_groth16_gate.wasm`.
//!
//! What it does with one `LECS2` K = 2 (484 B) or K = 8 (1,252 B) bundle:
//!
//! 1. strict `LECS2` parse (magic/version/kind/flags/trailer/canonical `Fr < q`/
//!    `ext_data_hash < 2^253`);
//! 2. v2 policy — `public_inputs[0] == 5,505,026`, signed-64 H-1
//!    `Σ vb_signed == unshield_amount_lem`, canonical exit / z→z rules, testnet
//!    `fee_lem == 0`, `ext_data_hash == SHA-256("LEC_EXT_DATA_V2" ‖ fields) & (2^253−1)`;
//! 3. the full **7-point `lec-groth16-gate`** verification (constant-time VK SHA-256
//!    pin, canonical compressed proof decode, on-curve + subgroup, non-identity,
//!    `gamma != delta`, exact public-input count 10 / 34, canonical `< Fr` inputs,
//!    BN254 pairing) against the **embedded** `vk2_v2_shielded.bin` (584 B, sha
//!    `0e246ab9…`) or `vk8_v2_shielded.bin` (1,352 B, sha `1c84a90c…`).
//!
//! A v1 `LECS1` bundle, a v1 proof, a tampered field, or a bundle with a non-matching
//! `ext_data_hash` never verifies here. Deadlines are height-dependent: the caller
//! (edge) must reject `deadline != 0 && current_height > deadline` **before** calling
//! this gate (blueprint D-23).
//!
//! The `LECS2` wire layout and `ext_data_hash` formula are re-implemented here on raw
//! bytes (no `rand`/`getrandom` dependency → the wasm has **zero imports** like the v1
//! gate) and pinned to the same golden vectors by `tests/gate_v2.rs`.
//!
//! The WASM C-ABI (`wasm32` only): `lec_gate_v2_abi_version`, `lec_gate_v2_alloc`,
//! `lec_gate_v2_ptr`, `verify_lecs2` (+ alias `lec_gate_v2_verify_lecs2`),
//! `lec_gate_v2_input_count`.

use lec_groth16_gate::{GateError, Groth16Gate};
use sha2::{Digest, Sha256};
use std::cell::RefCell;

/// SHA-256 pin of the embedded `vk2_v2_shielded.bin` (584 B).
pub const VK2_V2_SHA256: &str = "0e246ab99253f8ee3a744965a3aba9e3b1fad00fef994dd307b539e1121ef6d4";
/// SHA-256 pin of the embedded `vk8_v2_shielded.bin` (1,352 B).
pub const VK8_V2_SHA256: &str = "1c84a90c019a49088b91dca3ee681f0600b2a515a84af6304c646bd74bd19dd1";
/// Embedded compressed `vk2_v2_shielded.bin` (584 B, single-party testnet setup).
pub const VK2_V2_BYTES: &[u8] =
    include_bytes!("../../lec-groth16-shielded/fixtures/vk2_v2_shielded.bin");
/// Embedded compressed `vk8_v2_shielded.bin` (1,352 B, single-party testnet setup).
pub const VK8_V2_BYTES: &[u8] =
    include_bytes!("../../lec-groth16-shielded/fixtures/vk8_v2_shielded.bin");

const _: () = assert!(VK2_V2_BYTES.len() == 584);
const _: () = assert!(VK8_V2_BYTES.len() == 1352);

// ───────────────────────────── LECS2 v2 wire constants ─────────────────────────────
/// `LECS2` magic.
pub const LECS2_MAGIC: &[u8; 5] = b"LECS2";
/// Wire version byte.
pub const LECS2_WIRE_VERSION: u8 = 1;
/// Fixed header: magic(5) + version(1) + kind(1) + flags(1) + fee(8).
pub const LECS2_HEADER_BYTES: usize = 16;
/// Compressed BN254 Groth16 proof size.
pub const LECS2_PROOF_BYTES: usize = 128;
/// Per-action public input block.
pub const LECS2_ACTION_BYTES: usize = 128;
/// Exit metadata: ext(32) + recipient_pkh_32(32) + amount(8) + deadline(8).
pub const LECS2_EXIT_META_BYTES: usize = 80;
/// Trailer `u32 LE total_len`.
pub const LECS2_TRAILER_BYTES: usize = 4;
/// Canonical K = 2 bundle size (484 B).
pub const LECS2_K2_BYTES: usize = 484;
/// Canonical K = 8 bundle size (1,252 B).
pub const LECS2_K8_BYTES: usize = 1_252;
/// Maximum accepted `LECS2` bundle length.
pub const LECS2_MAX_BUNDLE_BYTES: usize = LECS2_K8_BYTES;
/// `domain_id_v2 = 0x54·2^16 + 2 = 5,505,026`.
pub const LECS2_DOMAIN_ID: u64 = 5_505_026;
/// `action_kind` for a shielded → shielded transfer.
pub const ACTION_KIND_SHIELDED_TRANSFER: u8 = 0x00;
/// `action_kind` for an Unshield exit.
pub const ACTION_KIND_UNSHIELD: u8 = 0x01;
/// LEC testnet chain id byte.
pub const LECS2_CHAIN_ID: u8 = 0x54;
/// `ext_data_hash` preimage domain (15 B, no NUL).
pub const EXT_DATA_DOMAIN: &[u8] = b"LEC_EXT_DATA_V2";
/// Maximum supply on the LEC testnet (`21,000,000 LEC × 10^8 lemoni`).
pub const LECS2_MAX_SUPPLY_LEM: u64 = 21_000_000 * 100_000_000;

/// ABI version reported to JS; bump on any layout/code change.
pub const ABI_VERSION: u32 = 1;
/// Maximum `LECS2` bundle length accepted by the gate bridge.
pub const MAX_BUNDLE_BYTES: usize = LECS2_MAX_BUNDLE_BYTES;

// ───────────────────────────── stable error codes (i32) ─────────────────────────────
/// Success.
pub const CODE_OK: i32 = 0;
/// Canonical proof encoding failure.
pub const CODE_INVALID_ENCODING: i32 = -1;
/// Trailing bytes after the canonical proof.
pub const CODE_TRAILING_BYTES: i32 = -2;
/// Point not in the prime-order subgroup / off-curve.
pub const CODE_SUBGROUP_CHECK_FAILED: i32 = -3;
/// Identity point where a non-zero point is required.
pub const CODE_IDENTITY_POINT: i32 = -4;
/// Degenerate verifying key (`gamma_g2 == delta_g2`).
pub const CODE_DEGENERATE_VERIFYING_KEY: i32 = -5;
/// Empty `gamma_abc_g1`.
pub const CODE_EMPTY_GAMMA_ABC: i32 = -6;
/// Too many public inputs.
pub const CODE_TOO_MANY_PUBLIC_INPUTS: i32 = -7;
/// Malformed (not 32-byte) public input.
pub const CODE_MALFORMED_PUBLIC_INPUT: i32 = -8;
/// Non-canonical scalar public input (`>= Fr::MODULUS`).
pub const CODE_NON_CANONICAL_SCALAR: i32 = -9;
/// Public-input count mismatch.
pub const CODE_PUBLIC_INPUT_COUNT_MISMATCH: i32 = -10;
/// Verifying-key SHA-256 != pinned digest.
pub const CODE_PVK_HASH_MISMATCH: i32 = -11;
/// Groth16 pairing check failed.
pub const CODE_VERIFICATION_FAILED: i32 = -12;
/// arkworks verifier error.
pub const CODE_VERIFY_ERROR: i32 = -13;
/// Bad argument (slot / length / kind).
pub const CODE_BAD_ARGUMENT: i32 = -14;
/// Gate not initialized.
pub const CODE_NOT_INITIALIZED: i32 = -15;
/// `LECS2` policy: domain id != 5,505,026.
pub const CODE_DOMAIN_ID: i32 = -20;
/// `LECS2` policy: `ext_data_hash` != recomputed.
pub const CODE_EXT_DATA_MISMATCH: i32 = -21;
/// `LECS2` policy: signed-64 `Σ vb != unshield_amount_lem` / overflow / supply.
pub const CODE_VALUE_BALANCE: i32 = -22;
/// `LECS2` policy: testnet fee must be 0.
pub const CODE_FEE_NONZERO: i32 = -23;
/// `LECS2` policy: recipient / canonical exit tuple invalid.
pub const CODE_RECIPIENT_INVALID: i32 = -24;
/// Non-canonical `Fr` / `ext_data_hash >= 2^253` on the wire.
pub const CODE_NON_CANONICAL: i32 = -25;
/// Structural `LECS2` parse failure.
pub const CODE_WITNESS_INVALID: i32 = -26;

fn code_for_gate_error(err: &GateError) -> i32 {
    match err {
        GateError::InvalidEncoding => CODE_INVALID_ENCODING,
        GateError::TrailingBytes => CODE_TRAILING_BYTES,
        GateError::SubgroupCheckFailed => CODE_SUBGROUP_CHECK_FAILED,
        GateError::IdentityPoint => CODE_IDENTITY_POINT,
        GateError::DegenerateVerifyingKey => CODE_DEGENERATE_VERIFYING_KEY,
        GateError::EmptyGammaAbc => CODE_EMPTY_GAMMA_ABC,
        GateError::TooManyPublicInputs(_) => CODE_TOO_MANY_PUBLIC_INPUTS,
        GateError::MalformedPublicInput { .. } => CODE_MALFORMED_PUBLIC_INPUT,
        GateError::NonCanonicalScalar { .. } => CODE_NON_CANONICAL_SCALAR,
        GateError::PublicInputCountMismatch { .. } => CODE_PUBLIC_INPUT_COUNT_MISMATCH,
        GateError::PvkHashMismatch => CODE_PVK_HASH_MISMATCH,
        GateError::VerificationFailed => CODE_VERIFICATION_FAILED,
        GateError::VerifyError(_) => CODE_VERIFY_ERROR,
        GateError::DuplicatePin(_) | GateError::UnknownCircuit(_) => CODE_BAD_ARGUMENT,
    }
}

// ───────────────────────────── BN254 Fr raw-byte helpers ─────────────────────────────
/// BN254 `Fr` modulus `q` as 4 little-endian `u64` limbs.
const FR_MODULUS_LIMBS: [u64; 4] = [
    0x43e1f593f0000001,
    0x2833e84879b97091,
    0xb85045b68181585d,
    0x30644e72e131a029,
];

fn le_limbs(bytes: &[u8]) -> [u64; 4] {
    let mut limbs = [0u64; 4];
    for (i, limb) in limbs.iter_mut().enumerate() {
        *limb = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().expect("8 bytes"));
    }
    limbs
}

fn cmp_limbs(a: &[u64; 4], b: &[u64; 4]) -> i32 {
    for i in (0..4).rev() {
        if a[i] < b[i] {
            return -1;
        }
        if a[i] > b[i] {
            return 1;
        }
    }
    0
}

fn sub_limbs(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = u64::from(b1) + u64::from(b2);
    }
    out
}

/// True iff the 32-byte little-endian integer is `< q` (canonical `Fr`).
pub fn is_canonical_fr(bytes: &[u8; 32]) -> bool {
    cmp_limbs(&le_limbs(bytes), &FR_MODULUS_LIMBS) < 0
}

/// `half = (q − 1) / 2` limbs.
fn half_modulus_limbs() -> [u64; 4] {
    // q - 1
    let one_minus = sub_limbs(&FR_MODULUS_LIMBS, &[1, 0, 0, 0]);
    // divide by 2 (shift right one bit across limbs, MSB first)
    let mut out = [0u64; 4];
    let mut carry = 0u64;
    for i in (0..4).rev() {
        out[i] = (one_minus[i] >> 1) | (carry << 63);
        carry = one_minus[i] & 1;
    }
    out
}

fn limbs_to_u64(l: &[u64; 4]) -> Option<u64> {
    if l[1] == 0 && l[2] == 0 && l[3] == 0 {
        Some(l[0])
    } else {
        None
    }
}

/// Re-interpret a canonical `Fr` byte word as the signed-64 H-1 `value_balance`:
/// values in the upper half of the field are `v − q`. `None` if the magnitude does
/// not fit in signed 64 bits.
pub fn value_balance_signed_64(bytes: &[u8; 32]) -> Option<i128> {
    let limbs = le_limbs(bytes);
    let half = half_modulus_limbs();
    if cmp_limbs(&limbs, &half) <= 0 {
        let mag = limbs_to_u64(&limbs)?;
        if mag > i64::MAX as u64 {
            return None;
        }
        Some(mag as i128)
    } else {
        let mag = sub_limbs(&FR_MODULUS_LIMBS, &limbs);
        let mag_u = limbs_to_u64(&mag)?;
        if mag_u > (1u64 << 63) {
            return None;
        }
        Some(-(mag_u as i128))
    }
}

/// Canonical `ext_data_hash` (Jack `#755`): raw 32-byte digest of
/// `"LEC_EXT_DATA_V2" ‖ u8(1) ‖ u8(0x54) ‖ u8(action_kind) ‖ recipient_pkh_32 ‖
/// u64le(unshield) ‖ u64le(fee) ‖ u64le(deadline)`, masked to the low 253 bits.
pub fn compute_ext_data_hash_bytes(
    action_kind: u8,
    recipient_pkh_32: &[u8; 32],
    unshield_lem: u64,
    fee_lem: u64,
    deadline_height: u64,
) -> [u8; 32] {
    let mut h = Sha256::new();
    Digest::update(&mut h, EXT_DATA_DOMAIN);
    Digest::update(&mut h, [1u8, LECS2_CHAIN_ID, action_kind]);
    Digest::update(&mut h, recipient_pkh_32);
    Digest::update(&mut h, unshield_lem.to_le_bytes());
    Digest::update(&mut h, fee_lem.to_le_bytes());
    Digest::update(&mut h, deadline_height.to_le_bytes());
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out[31] &= 0x1F; // keep the low 253 bits (< 2^253 < q)
    out
}

/// Gate rejection with a stable code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GateV2Error(pub i32);

impl GateV2Error {
    /// The stable negative code.
    pub fn code(self) -> i32 {
        self.0
    }
}

/// Parsed pieces of a `LECS2` bundle after strict parse + policy.
struct ParsedLecs2 {
    kind: u8,
    proof: [u8; LECS2_PROOF_BYTES],
    public_inputs: Vec<[u8; 32]>,
}

fn expected_len(k: usize) -> usize {
    LECS2_HEADER_BYTES
        + LECS2_PROOF_BYTES
        + k * LECS2_ACTION_BYTES
        + LECS2_EXIT_META_BYTES
        + LECS2_TRAILER_BYTES
}

fn parse_and_check_lecs2(bundle: &[u8]) -> Result<ParsedLecs2, i32> {
    if bundle.len() < LECS2_HEADER_BYTES + LECS2_PROOF_BYTES {
        return Err(CODE_WITNESS_INVALID);
    }
    if &bundle[0..5] != LECS2_MAGIC {
        return Err(CODE_WITNESS_INVALID);
    }
    if bundle[5] != LECS2_WIRE_VERSION {
        return Err(CODE_WITNESS_INVALID);
    }
    let kind = bundle[6];
    let k: usize = match kind {
        2 => 2,
        8 => 8,
        _ => return Err(CODE_WITNESS_INVALID),
    };
    if bundle[7] != 0 {
        return Err(CODE_WITNESS_INVALID);
    }
    let want = expected_len(k);
    if bundle.len() != want {
        return Err(CODE_WITNESS_INVALID);
    }
    let declared = u32::from_le_bytes(bundle[want - 4..].try_into().expect("4 bytes"));
    if declared as usize != want {
        return Err(CODE_WITNESS_INVALID);
    }
    let fee_lem = u64::from_le_bytes(bundle[8..16].try_into().expect("8 bytes"));
    let mut proof = [0u8; LECS2_PROOF_BYTES];
    proof.copy_from_slice(&bundle[LECS2_HEADER_BYTES..LECS2_HEADER_BYTES + LECS2_PROOF_BYTES]);

    let actions_start = LECS2_HEADER_BYTES + LECS2_PROOF_BYTES;
    let actions_end = actions_start + k * LECS2_ACTION_BYTES;
    let mut vb_words: Vec<[u8; 32]> = Vec::with_capacity(k);
    for i in 0..k {
        let base = actions_start + i * LECS2_ACTION_BYTES;
        for w in 0..4 {
            let off = base + w * 32;
            let mut word = [0u8; 32];
            word.copy_from_slice(&bundle[off..off + 32]);
            if !is_canonical_fr(&word) {
                return Err(CODE_NON_CANONICAL);
            }
            if w == 3 {
                vb_words.push(word);
            }
        }
    }
    let ext_off = actions_end;
    let mut ext = [0u8; 32];
    ext.copy_from_slice(&bundle[ext_off..ext_off + 32]);
    if ext[31] & 0xE0 != 0 || !is_canonical_fr(&ext) {
        return Err(CODE_NON_CANONICAL);
    }
    let pkh_off = ext_off + 32;
    let mut recipient_pkh_32 = [0u8; 32];
    recipient_pkh_32.copy_from_slice(&bundle[pkh_off..pkh_off + 32]);
    let amt_off = pkh_off + 32;
    let unshield_amount_lem = u64::from_le_bytes(bundle[amt_off..amt_off + 8].try_into().expect("8 bytes"));
    let dl_off = amt_off + 8;
    let deadline_height = u64::from_le_bytes(bundle[dl_off..dl_off + 8].try_into().expect("8 bytes"));

    // ---- v2 policy ---------------------------------------------------------------
    // H-1 signed-64 sum == unshield_amount_lem
    let mut sum: i128 = 0;
    for w in &vb_words {
        let Some(s) = value_balance_signed_64(w) else {
            return Err(CODE_VALUE_BALANCE);
        };
        sum += s;
    }
    if sum != unshield_amount_lem as i128 {
        return Err(CODE_VALUE_BALANCE);
    }
    // testnet fee must be 0
    if fee_lem != 0 {
        return Err(CODE_FEE_NONZERO);
    }
    // canonical exit / z→z tuple
    if unshield_amount_lem == 0 {
        if recipient_pkh_32.iter().any(|&b| b != 0) || deadline_height != 0 {
            return Err(CODE_RECIPIENT_INVALID);
        }
    } else {
        if recipient_pkh_32[20..32].iter().any(|&b| b != 0) {
            return Err(CODE_RECIPIENT_INVALID);
        }
        if recipient_pkh_32[..20].iter().all(|&b| b == 0) {
            return Err(CODE_RECIPIENT_INVALID);
        }
        if unshield_amount_lem > LECS2_MAX_SUPPLY_LEM {
            return Err(CODE_VALUE_BALANCE);
        }
    }
    // ext_data_hash must equal the canonical recomputation
    let action_kind = if unshield_amount_lem > 0 {
        ACTION_KIND_UNSHIELD
    } else {
        ACTION_KIND_SHIELDED_TRANSFER
    };
    let expected_ext =
        compute_ext_data_hash_bytes(action_kind, &recipient_pkh_32, unshield_amount_lem, fee_lem, deadline_height);
    if ext != expected_ext {
        return Err(CODE_EXT_DATA_MISMATCH);
    }

    // ---- public inputs: [domain_id_v2, (anchor, nf, cm_out, vb)×K, ext] -----------
    let mut public_inputs: Vec<[u8; 32]> = Vec::with_capacity(4 * k + 2);
    let mut domain_word = [0u8; 32];
    domain_word[..8].copy_from_slice(&LECS2_DOMAIN_ID.to_le_bytes());
    public_inputs.push(domain_word);
    for i in 0..4 * k {
        let off = actions_start + i * 32;
        let mut word = [0u8; 32];
        word.copy_from_slice(&bundle[off..off + 32]);
        public_inputs.push(word);
    }
    public_inputs.push(ext);

    Ok(ParsedLecs2 {
        kind,
        proof,
        public_inputs,
    })
}

fn hex_pin_to_digest(pin_hex: &str) -> [u8; 32] {
    let bytes = hex::decode(pin_hex).expect("compile-time pin is valid hex");
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

/// The two pinned circuit-v2 gates (slot 0 = K=2 vk2_v2, slot 1 = K=8 vk8_v2).
pub struct GateV2 {
    gates: [Groth16Gate; 2],
}

impl GateV2 {
    /// Build the v2 gates from the embedded `vk2_v2_shielded.bin` / `vk8_v2_shielded.bin`
    /// bytes, checking each against its compile-time SHA-256 pin.
    pub fn from_embedded() -> Result<Self, GateError> {
        let vk2 = Groth16Gate::from_pinned_vk(2, VK2_V2_BYTES, hex_pin_to_digest(VK2_V2_SHA256))?;
        let vk8 = Groth16Gate::from_pinned_vk(2, VK8_V2_BYTES, hex_pin_to_digest(VK8_V2_SHA256))?;
        if vk2.n_public_inputs() != 10 || vk8.n_public_inputs() != 34 {
            return Err(GateError::PublicInputCountMismatch {
                expected: 10,
                got: vk2.n_public_inputs(),
            });
        }
        Ok(Self { gates: [vk2, vk8] })
    }

    /// Build the v2 gates from explicit VK bytes + pins (native tests / pin-drift tests).
    pub fn from_bytes(
        vk2_bytes: &[u8],
        vk2_pin: [u8; 32],
        vk8_bytes: &[u8],
        vk8_pin: [u8; 32],
    ) -> Result<Self, GateError> {
        let vk2 = Groth16Gate::from_pinned_vk(2, vk2_bytes, vk2_pin)?;
        let vk8 = Groth16Gate::from_pinned_vk(2, vk8_bytes, vk8_pin)?;
        Ok(Self { gates: [vk2, vk8] })
    }

    /// Public-input count of the pinned v2 circuit for `kind` (`2 → 10`, `8 → 34`).
    pub fn input_count(&self, kind: u8) -> Option<usize> {
        match kind {
            2 => Some(self.gates[0].n_public_inputs()),
            8 => Some(self.gates[1].n_public_inputs()),
            _ => None,
        }
    }

    /// **Verify a `LECS2` bundle**: strict parse + v2 policy + the full 7-point Groth16
    /// gate against the pinned v2 VK selected by bundle kind.
    pub fn verify_lecs2(&self, bundle: &[u8]) -> Result<(), i32> {
        if bundle.is_empty() || bundle.len() > MAX_BUNDLE_BYTES {
            return Err(CODE_BAD_ARGUMENT);
        }
        let parsed = parse_and_check_lecs2(bundle)?;
        let gate = match parsed.kind {
            2 => &self.gates[0],
            8 => &self.gates[1],
            _ => return Err(CODE_BAD_ARGUMENT),
        };
        gate.verify(&parsed.proof, &parsed.public_inputs)
            .map_err(|e| code_for_gate_error(&e))
    }
}

thread_local! {
    static EMBEDDED_GATE: RefCell<Option<Result<GateV2, i32>>> = const { RefCell::new(None) };
}

/// Run `f` with the lazily built embedded-pin `GateV2` (fail-closed if init fails).
pub fn with_embedded_gate<T>(f: impl FnOnce(&GateV2) -> T, on_init_error: T) -> T {
    EMBEDDED_GATE.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            let built = GateV2::from_embedded().map_err(|e| code_for_gate_error(&e));
            *slot = Some(built);
        }
        match slot.as_ref().expect("populated above") {
            Ok(gate) => f(gate),
            Err(_) => on_init_error,
        }
    })
}

/// Verify a `LECS2` bundle against the embedded pinned v2 verifying keys (0 = OK,
/// negative stable error code otherwise).
pub fn verify_lecs2_bundle(bundle: &[u8]) -> i32 {
    with_embedded_gate(
        |gate| match gate.verify_lecs2(bundle) {
            Ok(()) => CODE_OK,
            Err(code) => code,
        },
        CODE_PVK_HASH_MISMATCH,
    )
}

/// Static check that the embedded VK bytes hash to their compile-time pins.
pub fn embedded_pins_ok() -> bool {
    let p2 = hex_pin_to_digest(VK2_V2_SHA256);
    let p8 = hex_pin_to_digest(VK8_V2_SHA256);
    let sha = |bytes: &[u8]| {
        let d = Sha256::digest(bytes);
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    };
    sha(VK2_V2_BYTES) == p2 && sha(VK8_V2_BYTES) == p8
}

#[cfg(target_arch = "wasm32")]
pub mod wasm;
