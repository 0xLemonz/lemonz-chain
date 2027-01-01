//! **`lec-groth16-gate-v3`** — Phase 14B standalone bundle-level gate for **MASP v3**
//! (`LECS3` 420 B + `LECM3` 388 B), compiled to `lec_groth16_gate_v3.wasm` alongside
//! the untouched `lec_groth16_gate.wasm` (v1) and `lec_groth16_gate_v2.wasm` (v2).
//!
//! What it does:
//!
//! * **`LECS3`** (420 B, 10 public inputs, `vk2_v3.bin` 584 B):
//!   1. strict parse (magic/version/kind/flags/trailer/canonical `Fr < q`/
//!      `ext_data_hash < 2^253`);
//!   2. v3 policy — `fee_lem == 0`; `pool_out == 0` ⇒ TRANSFER (`asset_id == 0^32`,
//!      `deadline == 0`, `ext == ext_data_hash_v3(0x00, 0^32, 0, 0, 0)`); `pool_out > 0`
//!      ⇒ BURN (`ext == ext_data_hash_v3(0x01, asset_id, pool_out, 0, deadline)`) or
//!      the FEE_BURN shape (`pool_out == 500,000,000`, `asset_id == 0^32`; the
//!      `ext == feeExt(create_digest, created_asset_id, icon_sha256)` binding is
//!      enforced by the cloud `LECMA1` policy, not here);
//!   3. the full **7-point `lec-groth16-gate`** verification against the embedded
//!      pinned `vk2_v3.bin` (sha `03d137e3…f315`).
//! * **`LECM3`** (388 B, 6 public inputs, `vk_mint_v3.bin` 456 B):
//!   1. strict parse + faucet voucher policy (`asset_id == 0^32`, `pool_in ==
//!      1,000,000,000`, `faucet_pk != 0^32`, `voucher_digest = SHA-256("LEC_FAUCET_
//!      VOUCHER_V3" ‖ 1 ‖ 0x54 ‖ 0x54 ‖ genesis_hash ‖ nonce ‖ pool_in ‖ expiry)`,
//!      `ext == ext_mint(genesis_hash, voucher_digest, 0^32, pool_in)`);
//!   2. the full 7-point verification against the embedded pinned `vk_mint_v3.bin`
//!      (sha `66cb9bee…b30f`).
//! * **Embedded mint bundle** (264 B, inside `LECMA1`, same 6 public inputs + the
//!   same pinned `vk_mint_v3.bin`): `pool_in u64le(8) | proof(128) | cm_out_0[32] |
//!   cm_out_1[32] | asset_id[32] | ext_data_hash[32]`. Strict canonical parse
//!   (proof 128 B, canonical `Fr` commitments / `asset_id`, `ext_data_hash < 2^253`,
//!   `0 < pool_in ≤ MAX_SUPPLY_LEM`) then the full 7-point Groth16 check with public
//!   inputs `[domain_mint, le32ToFr(asset_id), pool_in, ext, cm_out_0, cm_out_1]`.
//!   The caller still enforces the `ext_mint(create_digest | mint_body_digest, asset_id,
//!   pool_in)` binding, asset registry / authority / supply caps before/after the gate.
//!
//! The caller (edge/DO) still checks deadline expiry, the faucet Ed25519 voucher
//! signature, nonce replay and the `LECMA1` fee-burn `feeExt` binding **before** calling
//! this gate (height/policy cheap checks first, blueprint D-32/D-33).
//!
//! No `rand`/`getrandom` dependency → the wasm has **zero imports** (same pattern as
//! the v1/v2 gates).
//!
//! WASM C-ABI (`wasm32` only): `lec_gate_v3_abi_version`, `lec_gate_v3_alloc`,
//! `lec_gate_v3_ptr`, `verify_lecs3` (+ alias `lec_gate_v3_verify_lecs3`),
//! `lec_gate_v3_aux_alloc`, `lec_gate_v3_aux_ptr`, `verify_lecm3`,
//! `verify_mint_note` (+ alias `lec_gate_v3_verify_mint_note`),
//! `lec_gate_v3_input_count`.

use lec_groth16_gate::{GateError, Groth16Gate};
use sha2::{Digest, Sha256};
use std::cell::RefCell;

/// SHA-256 pin of the embedded `vk2_v3.bin` (584 B).
pub const VK2_V3_SHA256: &str = "03d137e3d88bc53eab026e46530b69a521b3db2cc5fa91023a2da6e17e7bf315";
/// SHA-256 pin of the embedded `vk_mint_v3.bin` (456 B).
pub const VK_MINT_V3_SHA256: &str =
    "66cb9bee914c71a6c1188e8928393caedcc2c543648039d12541c614cd20b30f";
/// Embedded compressed `vk2_v3.bin` (584 B, single-party testnet setup).
pub const VK2_V3_BYTES: &[u8] = include_bytes!("../../lec-groth16-shielded/fixtures/vk2_v3.bin");
/// Embedded compressed `vk_mint_v3.bin` (456 B, single-party testnet setup).
pub const VK_MINT_V3_BYTES: &[u8] =
    include_bytes!("../../lec-groth16-shielded/fixtures/vk_mint_v3.bin");

const _: () = assert!(VK2_V3_BYTES.len() == 584);
const _: () = assert!(VK_MINT_V3_BYTES.len() == 456);

// ───────────────────────────── wire constants ─────────────────────────────
/// `LECS3` magic.
pub const LECS3_MAGIC: &[u8; 5] = b"LECS3";
/// `LECS3` K=2 wire length.
pub const LECS3_K2_BYTES: usize = 420;
/// `LECM3` magic.
pub const LECM3_MAGIC: &[u8; 5] = b"LECM3";
/// `LECM3` wire length.
pub const LECM3_BYTES: usize = 388;
/// Embedded `LECMA1` mint bundle length (`pool_in | proof | cm0 | cm1 | asset_id | ext`).
pub const MINT_NOTE_BYTES: usize = 264;
/// `domain_id_v3 = 0x54·2^16 + 3 = 5,505,027`.
pub const LECS3_DOMAIN_ID: u64 = 5_505_027;
/// `domain_id_mint = 0x54·2^16 + 4 = 5,505,028`.
pub const LECM3_DOMAIN_ID: u64 = 5_505_028;
/// LEC testnet chain id byte.
pub const CHAIN_ID: u8 = 0x54;
/// Faucet drip: 10 LEC = 1,000,000,000 lemoni.
pub const SHIELDED_FAUCET_DRIP_LEM: u64 = 1_000_000_000;
/// Fee burn: 5 LEC = 500,000,000 lemoni.
pub const FEE_BURN_LEM: u64 = 500_000_000;
/// Maximum supply bound (`21,000,000 LEC × 10^8`).
pub const LECS3_MAX_SUPPLY_LEM: u64 = 21_000_000 * 100_000_000;
/// `action_kind` values.
pub const ACTION_KIND_TRANSFER: u8 = 0x00;
pub const ACTION_KIND_BURN: u8 = 0x01;
pub const ACTION_KIND_FEE_BURN: u8 = 0x02;

/// Maximum `LECS3` bundle length accepted by the bridge.
pub const MAX_LECS3_BYTES: usize = 512;
/// Maximum `LECM3` bundle length accepted by the bridge.
pub const MAX_LECM3_BYTES: usize = 512;
/// Maximum embedded mint bundle length accepted by the bridge (exact 264 on the wire).
pub const MAX_MINT_NOTE_BYTES: usize = 264;
/// Maximum bundle length accepted by the single scratch buffer.
pub const MAX_BUNDLE_BYTES: usize = 512;
/// Auxiliary buffer size (32-byte genesis hash for `verify_lecm3`).
pub const AUX_BYTES: usize = 32;

/// ABI version reported to JS; bump on any layout/code change.
/// `2` — adds the `verify_mint_note` export (embedded `MintNoteCircuit` bundle).
pub const ABI_VERSION: u32 = 2;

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
/// v3 policy: domain id mismatch.
pub const CODE_DOMAIN_ID: i32 = -20;
/// v3 policy: `ext_data_hash` != recomputed.
pub const CODE_EXT_DATA_MISMATCH: i32 = -21;
/// v3 policy: `pool_out` / `pool_in` / supply / value-balance violation.
pub const CODE_VALUE_BALANCE: i32 = -22;
/// v3 policy: testnet fee must be 0.
pub const CODE_FEE_NONZERO: i32 = -23;
/// v3 policy: asset id invalid (`0`/non-canonical/disallowed).
pub const CODE_ASSET_ID_INVALID: i32 = -24;
/// Non-canonical `Fr` / `ext_data_hash >= 2^253` on the wire.
pub const CODE_NON_CANONICAL: i32 = -25;
/// Structural wire parse failure.
pub const CODE_WITNESS_INVALID: i32 = -26;
/// `deadline != 0` on a TRANSFER.
pub const CODE_DEADLINE_INVALID: i32 = -27;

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
const FR_MODULUS_LIMBS: [u64; 4] = [
    0x43e1f593f0000001,
    0x2833e84879b97091,
    0xb85045b68181585d,
    0x30644e72e131a029,
];

fn le_limbs(bytes: &[u8; 32]) -> [u64; 4] {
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

/// True iff the 32-byte little-endian integer is `< q` (canonical `Fr`).
pub fn is_canonical_fr(bytes: &[u8; 32]) -> bool {
    cmp_limbs(&le_limbs(bytes), &FR_MODULUS_LIMBS) < 0
}

/// 32-byte little-endian word of a `u64` public input (the upper 24 bytes are zero).
fn u64_word(value: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[..8].copy_from_slice(&value.to_le_bytes());
    w
}

fn sha256_words(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

fn mask253(mut word: [u8; 32]) -> [u8; 32] {
    word[31] &= 0x1F;
    word
}

/// `ext_data_hash_v3(kind, asset_id, pool_out, fee_lem, deadline)` as raw 32 bytes.
pub fn compute_ext_data_hash_bytes_v3(
    action_kind: u8,
    asset_id: &[u8; 32],
    pool_out: u64,
    fee_lem: u64,
    deadline_height: u64,
) -> [u8; 32] {
    let chain = [1u8, CHAIN_ID, action_kind];
    let pool = pool_out.to_le_bytes();
    let fee = fee_lem.to_le_bytes();
    let deadline = deadline_height.to_le_bytes();
    mask253(sha256_words(&[
        b"LEC_EXT_DATA_V3",
        &chain,
        asset_id,
        &pool,
        &fee,
        &deadline,
    ]))
}

/// `voucher_digest` for the standalone faucet `LECM3`.
pub fn compute_voucher_digest_v3(
    genesis_hash: &[u8; 32],
    nonce: u64,
    value_lem: u64,
    expiry_height: u64,
) -> [u8; 32] {
    let net = [1u8, CHAIN_ID, CHAIN_ID];
    let nonce = nonce.to_le_bytes();
    let value = value_lem.to_le_bytes();
    let expiry = expiry_height.to_le_bytes();
    sha256_words(&[
        b"LEC_FAUCET_VOUCHER_V3",
        &net,
        genesis_hash,
        &nonce,
        &value,
        &expiry,
    ])
}

/// `ext_mint(genesis_hash, auth_digest, asset_id, pool_in)` as raw 32 bytes.
pub fn compute_mint_ext_bytes_v3(
    genesis_hash: &[u8; 32],
    auth_digest: &[u8; 32],
    asset_id: &[u8; 32],
    pool_in: u64,
) -> [u8; 32] {
    let net = [1u8, CHAIN_ID, CHAIN_ID];
    let pool = pool_in.to_le_bytes();
    mask253(sha256_words(&[
        b"LEC_MINT_V3",
        &net,
        genesis_hash,
        auth_digest,
        asset_id,
        &pool,
    ]))
}

/// Gate rejection with a stable code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GateV3Error(pub i32);

impl GateV3Error {
    /// The stable negative code.
    pub fn code(self) -> i32 {
        self.0
    }
}

struct ParsedBundle {
    proof: [u8; 128],
    public_inputs: Vec<[u8; 32]>,
}

fn parse_word(bytes: &[u8]) -> Result<[u8; 32], i32> {
    let mut w = [0u8; 32];
    w.copy_from_slice(bytes);
    if !is_canonical_fr(&w) {
        return Err(CODE_NON_CANONICAL);
    }
    Ok(w)
}

/// Strict `LECS3` parse + v3 policy. Returns proof + 10 public-input words.
fn parse_and_check_lecs3(bundle: &[u8]) -> Result<ParsedBundle, i32> {
    if bundle.len() != LECS3_K2_BYTES {
        return Err(CODE_WITNESS_INVALID);
    }
    if &bundle[0..5] != LECS3_MAGIC || bundle[5] != 1 || bundle[6] != 2 || bundle[7] != 0 {
        return Err(CODE_WITNESS_INVALID);
    }
    let declared = u32::from_le_bytes(bundle[416..420].try_into().expect("4 bytes"));
    if declared as usize != LECS3_K2_BYTES {
        return Err(CODE_WITNESS_INVALID);
    }
    let fee_lem = u64::from_le_bytes(bundle[8..16].try_into().expect("8 bytes"));
    let pool_out = u64::from_le_bytes(bundle[368..376].try_into().expect("8 bytes"));
    let deadline_height = u64::from_le_bytes(bundle[376..384].try_into().expect("8 bytes"));
    if fee_lem != 0 {
        return Err(CODE_FEE_NONZERO);
    }
    let mut proof = [0u8; 128];
    proof.copy_from_slice(&bundle[16..144]);
    let mut action_words: Vec<[u8; 32]> = Vec::with_capacity(6);
    for i in 0..6 {
        let off = 144 + i * 32;
        action_words.push(parse_word(&bundle[off..off + 32])?);
    }
    let mut asset_id = [0u8; 32];
    asset_id.copy_from_slice(&bundle[336..368]);
    if !is_canonical_fr(&asset_id) {
        return Err(CODE_NON_CANONICAL);
    }
    let mut ext = [0u8; 32];
    ext.copy_from_slice(&bundle[384..416]);
    if ext[31] & 0xE0 != 0 || !is_canonical_fr(&ext) {
        return Err(CODE_NON_CANONICAL);
    }

    let zero32 = [0u8; 32];
    let boundary_word: [u8; 32];
    if pool_out == 0 {
        // TRANSFER: hidden asset, constant null ext hash, no deadline.
        if asset_id != zero32 {
            return Err(CODE_ASSET_ID_INVALID);
        }
        if deadline_height != 0 {
            return Err(CODE_DEADLINE_INVALID);
        }
        let expected = compute_ext_data_hash_bytes_v3(0, &zero32, 0, 0, 0);
        if ext != expected {
            return Err(CODE_EXT_DATA_MISMATCH);
        }
        boundary_word = zero32;
    } else {
        if pool_out > LECS3_MAX_SUPPLY_LEM {
            return Err(CODE_VALUE_BALANCE);
        }
        let burn_ext = compute_ext_data_hash_bytes_v3(1, &asset_id, pool_out, 0, deadline_height);
        if ext == burn_ext {
            boundary_word = asset_id;
        } else if pool_out == FEE_BURN_LEM && asset_id == zero32 {
            // FEE_BURN shape: the `feeExt` create binding is checked by the cloud
            // LECMA1 policy; the proof still binds `ext` as a public input.
            boundary_word = zero32;
        } else {
            return Err(CODE_EXT_DATA_MISMATCH);
        }
    }

    let mut public_inputs = Vec::with_capacity(10);
    public_inputs.push(u64_word(LECS3_DOMAIN_ID));
    public_inputs.extend_from_slice(&action_words);
    public_inputs.push(boundary_word);
    public_inputs.push(u64_word(pool_out));
    public_inputs.push(ext);
    Ok(ParsedBundle {
        proof,
        public_inputs,
    })
}

/// Strict `LECM3` parse + faucet voucher policy against `genesis_hash`.
/// Returns proof + 6 public-input words.
fn parse_and_check_lecm3(bundle: &[u8], genesis_hash: &[u8; 32]) -> Result<ParsedBundle, i32> {
    if bundle.len() != LECM3_BYTES {
        return Err(CODE_WITNESS_INVALID);
    }
    if &bundle[0..5] != LECM3_MAGIC || bundle[5] != 1 || bundle[6] != 2 || bundle[7] != 0 {
        return Err(CODE_WITNESS_INVALID);
    }
    let declared = u32::from_le_bytes(bundle[384..388].try_into().expect("4 bytes"));
    if declared as usize != LECM3_BYTES {
        return Err(CODE_WITNESS_INVALID);
    }
    let pool_in = u64::from_le_bytes(bundle[8..16].try_into().expect("8 bytes"));
    let mut proof = [0u8; 128];
    proof.copy_from_slice(&bundle[16..144]);
    let cm0 = parse_word(&bundle[144..176])?;
    let cm1 = parse_word(&bundle[176..208])?;
    let mut asset_id = [0u8; 32];
    asset_id.copy_from_slice(&bundle[208..240]);
    if !is_canonical_fr(&asset_id) {
        return Err(CODE_NON_CANONICAL);
    }
    let mut ext = [0u8; 32];
    ext.copy_from_slice(&bundle[240..272]);
    if ext[31] & 0xE0 != 0 || !is_canonical_fr(&ext) {
        return Err(CODE_NON_CANONICAL);
    }
    let nonce = u64::from_le_bytes(bundle[272..280].try_into().expect("8 bytes"));
    let expiry_height = u64::from_le_bytes(bundle[280..288].try_into().expect("8 bytes"));
    let faucet_pk = &bundle[288..320];

    // faucet voucher policy (native LEC only, fixed drip, binding ext_mint).
    if asset_id != [0u8; 32] {
        return Err(CODE_ASSET_ID_INVALID);
    }
    if pool_in != SHIELDED_FAUCET_DRIP_LEM {
        return Err(CODE_VALUE_BALANCE);
    }
    if faucet_pk.iter().all(|&b| b == 0) {
        return Err(CODE_WITNESS_INVALID);
    }
    let voucher_digest = compute_voucher_digest_v3(genesis_hash, nonce, pool_in, expiry_height);
    let expected_ext = compute_mint_ext_bytes_v3(genesis_hash, &voucher_digest, &asset_id, pool_in);
    if ext != expected_ext {
        return Err(CODE_EXT_DATA_MISMATCH);
    }

    let public_inputs = vec![
        u64_word(LECM3_DOMAIN_ID),
        [0u8; 32], // boundary_asset_tag = le32ToFr(asset_id = 0)
        u64_word(pool_in),
        ext,
        cm0,
        cm1,
    ];
    Ok(ParsedBundle {
        proof,
        public_inputs,
    })
}

/// Strict embedded mint-bundle parse (264 B). Returns proof + 6 public-input words
/// `[domain_mint, le32ToFr(asset_id), pool_in, ext_data_hash, cm_out_0, cm_out_1]`.
///
/// Policy enforced here (cheap + purely structural): canonical `Fr` for `cm_out_0`,
/// `cm_out_1`, `asset_id` and `ext_data_hash`; `ext_data_hash < 2^253`; `pool_in > 0`
/// and `pool_in ≤ LECS3_MAX_SUPPLY_LEM`. The `ext_mint(...)` binding, asset-authority
/// and remaining-supply checks are consensus policy in the caller (edge/DO).
fn parse_and_check_mint_note(bundle: &[u8]) -> Result<ParsedBundle, i32> {
    if bundle.len() != MINT_NOTE_BYTES {
        return Err(CODE_WITNESS_INVALID);
    }
    let pool_in = u64::from_le_bytes(bundle[0..8].try_into().expect("8 bytes"));
    if pool_in == 0 || pool_in > LECS3_MAX_SUPPLY_LEM {
        return Err(CODE_VALUE_BALANCE);
    }
    let mut proof = [0u8; 128];
    proof.copy_from_slice(&bundle[8..136]);
    let cm0 = parse_word(&bundle[136..168])?;
    let cm1 = parse_word(&bundle[168..200])?;
    let mut asset_id = [0u8; 32];
    asset_id.copy_from_slice(&bundle[200..232]);
    if !is_canonical_fr(&asset_id) {
        return Err(CODE_NON_CANONICAL);
    }
    let mut ext = [0u8; 32];
    ext.copy_from_slice(&bundle[232..264]);
    if ext[31] & 0xE0 != 0 || !is_canonical_fr(&ext) {
        return Err(CODE_NON_CANONICAL);
    }
    let public_inputs = vec![
        u64_word(LECM3_DOMAIN_ID),
        asset_id, // boundary_asset_tag = le32ToFr(asset_id)
        u64_word(pool_in),
        ext,
        cm0,
        cm1,
    ];
    Ok(ParsedBundle {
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

/// The two pinned MASP v3 gates (slot 0 = `vk2_v3`, slot 1 = `vk_mint_v3`).
pub struct GateV3 {
    gates: [Groth16Gate; 2],
}

impl GateV3 {
    /// Build from the embedded `vk2_v3.bin` / `vk_mint_v3.bin`, checking each against
    /// its compile-time SHA-256 pin.
    pub fn from_embedded() -> Result<Self, GateError> {
        let v3 = Groth16Gate::from_pinned_vk(3, VK2_V3_BYTES, hex_pin_to_digest(VK2_V3_SHA256))?;
        let mint =
            Groth16Gate::from_pinned_vk(4, VK_MINT_V3_BYTES, hex_pin_to_digest(VK_MINT_V3_SHA256))?;
        if v3.n_public_inputs() != 10 || mint.n_public_inputs() != 6 {
            return Err(GateError::PublicInputCountMismatch {
                expected: 10,
                got: v3.n_public_inputs(),
            });
        }
        Ok(Self { gates: [v3, mint] })
    }

    /// Build from explicit VK bytes + pins (native tests / pin-drift tests).
    pub fn from_bytes(
        vk2_v3_bytes: &[u8],
        vk2_v3_pin: [u8; 32],
        vk_mint_bytes: &[u8],
        vk_mint_pin: [u8; 32],
    ) -> Result<Self, GateError> {
        let v3 = Groth16Gate::from_pinned_vk(3, vk2_v3_bytes, vk2_v3_pin)?;
        let mint = Groth16Gate::from_pinned_vk(4, vk_mint_bytes, vk_mint_pin)?;
        Ok(Self { gates: [v3, mint] })
    }

    /// Public-input count of the pinned v3 circuit for `slot` (`0 → 10`, `1 → 6`).
    pub fn input_count(&self, slot: u8) -> Option<usize> {
        match slot {
            0 => Some(self.gates[0].n_public_inputs()),
            1 => Some(self.gates[1].n_public_inputs()),
            _ => None,
        }
    }

    /// **Verify a `LECS3` bundle** (strict parse + v3 policy + 7-point Groth16 gate).
    pub fn verify_lecs3(&self, bundle: &[u8]) -> Result<(), i32> {
        if bundle.is_empty() || bundle.len() > MAX_LECS3_BYTES {
            return Err(CODE_BAD_ARGUMENT);
        }
        let parsed = parse_and_check_lecs3(bundle)?;
        self.gates[0]
            .verify(&parsed.proof, &parsed.public_inputs)
            .map_err(|e| code_for_gate_error(&e))
    }

    /// **Verify a `LECM3` faucet mint bundle** against the chain `genesis_hash`.
    pub fn verify_lecm3(&self, bundle: &[u8], genesis_hash: &[u8; 32]) -> Result<(), i32> {
        if bundle.is_empty() || bundle.len() > MAX_LECM3_BYTES {
            return Err(CODE_BAD_ARGUMENT);
        }
        let parsed = parse_and_check_lecm3(bundle, genesis_hash)?;
        self.gates[1]
            .verify(&parsed.proof, &parsed.public_inputs)
            .map_err(|e| code_for_gate_error(&e))
    }

    /// **Verify an embedded 264-byte `LECMA1` mint bundle** (`MintNoteCircuit` proof against
    /// the pinned `vk_mint_v3.bin`). No genesis/policy binding here — the caller checks the
    /// canonical `ext_mint(...)` binding and asset/supply invariants.
    pub fn verify_mint_note(&self, bundle: &[u8]) -> Result<(), i32> {
        if bundle.is_empty() || bundle.len() > MAX_MINT_NOTE_BYTES {
            return Err(CODE_BAD_ARGUMENT);
        }
        let parsed = parse_and_check_mint_note(bundle)?;
        self.gates[1]
            .verify(&parsed.proof, &parsed.public_inputs)
            .map_err(|e| code_for_gate_error(&e))
    }
}

thread_local! {
    static EMBEDDED_GATE: RefCell<Option<Result<GateV3, i32>>> = const { RefCell::new(None) };
}

/// Run `f` with the lazily built embedded-pin `GateV3` (fail-closed if init fails).
pub fn with_embedded_gate<T>(f: impl FnOnce(&GateV3) -> T, on_init_error: T) -> T {
    EMBEDDED_GATE.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            let built = GateV3::from_embedded().map_err(|e| code_for_gate_error(&e));
            *slot = Some(built);
        }
        match slot.as_ref().expect("populated above") {
            Ok(gate) => f(gate),
            Err(_) => on_init_error,
        }
    })
}

/// Verify a `LECS3` bundle against the embedded pinned VKs (0 = OK, negative error).
pub fn verify_lecs3_bundle(bundle: &[u8]) -> i32 {
    with_embedded_gate(
        |gate| match gate.verify_lecs3(bundle) {
            Ok(()) => CODE_OK,
            Err(code) => code,
        },
        CODE_PVK_HASH_MISMATCH,
    )
}

/// Verify a `LECM3` faucet mint bundle against the embedded pinned VK and
/// `genesis_hash` (0 = OK, negative error).
pub fn verify_lecm3_bundle(bundle: &[u8], genesis_hash: &[u8; 32]) -> i32 {
    with_embedded_gate(
        |gate| match gate.verify_lecm3(bundle, genesis_hash) {
            Ok(()) => CODE_OK,
            Err(code) => code,
        },
        CODE_PVK_HASH_MISMATCH,
    )
}

/// Verify an embedded 264-byte `LECMA1` mint bundle against the embedded pinned
/// `vk_mint_v3` (0 = OK, negative stable error code).
pub fn verify_mint_note_bundle(bundle: &[u8]) -> i32 {
    with_embedded_gate(
        |gate| match gate.verify_mint_note(bundle) {
            Ok(()) => CODE_OK,
            Err(code) => code,
        },
        CODE_PVK_HASH_MISMATCH,
    )
}

/// Static check that the embedded VK bytes hash to their compile-time pins.
pub fn embedded_pins_ok() -> bool {
    let sha = |bytes: &[u8]| -> [u8; 32] {
        let mut h = Sha256::new();
        Digest::update(&mut h, bytes);
        let d = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    };
    sha(VK2_V3_BYTES) == hex_pin_to_digest(VK2_V3_SHA256)
        && sha(VK_MINT_V3_BYTES) == hex_pin_to_digest(VK_MINT_V3_SHA256)
}

#[cfg(target_arch = "wasm32")]
pub mod wasm;
