//! `wasm32` C-ABI bridge for the Cloud-LEC edge verifier (`apps/cloud/src/verifier.ts`).
//!
//! The bridge is intentionally tiny: it owns two pinned [`Groth16Gate`] slots (one per
//! `ActionBundleCircuit` kind — `2` actions / 23 public inputs and `8` actions /
//! 71 public inputs) and exposes a handful of `extern "C"` functions operating on
//! fixed scratch slots inside the module's linear memory.
//!
//! Slot map (all writes go through [`lec_gate_alloc`], which returns a pointer into
//! the wasm linear memory that JS writes into):
//!
//! | slot | purpose                                            |
//! |-----:|----------------------------------------------------|
//! | 0    | pinned `VerifyingKey`/`PreparedVerifyingKey` bytes |
//! | 1    | proof bytes (compressed Groth16, 128 B)            |
//! | 2    | canonical public inputs (`n × 32` B, LE)           |
//! | 3    | expected 32-byte `EXPECTED_PVK_SHA256` pin         |
//! | 4    | compressed G1 point input (32 B, decompression)    |
//! | 5    | decompressed G1 `x || y` output (64 B)             |
//!
//! The 7-point gate itself lives in [`crate`] (shared with native tests): this file
//! only marshals buffers and maps [`GateError`] to a stable negative error code.

use crate::{GateError, Groth16Gate, PinnedArtifact};
use ark_bn254::G1Affine;
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField};
use ark_serialize::CanonicalDeserialize;
use std::cell::RefCell;

/// ABI version reported to JS; bump on any layout/code change.
pub const ABI_VERSION: u32 = 1;

/// Stable error codes (mirrored in `apps/cloud/src/verifier.ts`). Zero is success.
pub const CODE_OK: i32 = 0;
pub const CODE_INVALID_ENCODING: i32 = -1;
pub const CODE_TRAILING_BYTES: i32 = -2;
pub const CODE_SUBGROUP_CHECK_FAILED: i32 = -3;
pub const CODE_IDENTITY_POINT: i32 = -4;
pub const CODE_DEGENERATE_VERIFYING_KEY: i32 = -5;
pub const CODE_EMPTY_GAMMA_ABC: i32 = -6;
pub const CODE_TOO_MANY_PUBLIC_INPUTS: i32 = -7;
pub const CODE_MALFORMED_PUBLIC_INPUT: i32 = -8;
pub const CODE_NON_CANONICAL_SCALAR: i32 = -9;
pub const CODE_PUBLIC_INPUT_COUNT_MISMATCH: i32 = -10;
pub const CODE_PVK_HASH_MISMATCH: i32 = -11;
pub const CODE_VERIFICATION_FAILED: i32 = -12;
pub const CODE_VERIFY_ERROR: i32 = -13;
pub const CODE_BAD_ARGUMENT: i32 = -14;
pub const CODE_NOT_INITIALIZED: i32 = -15;

pub const SLOT_VK: u32 = 0;
pub const SLOT_PROOF: u32 = 1;
pub const SLOT_INPUTS: u32 = 2;
pub const SLOT_EXPECTED: u32 = 3;
pub const SLOT_G1_IN: u32 = 4;
pub const SLOT_G1_OUT: u32 = 5;

/// Hard upper bounds so a bad JS call cannot grow the wasm heap unboundedly
/// (Workers Free isolate limit is 128 MB).
pub const MAX_VK_BYTES: u32 = 65_536;
pub const MAX_PROOF_BYTES: u32 = 512;
pub const MAX_INPUTS_BYTES: u32 = 128 * 32;
pub const MAX_SHA_BYTES: u32 = 32;
pub const MAX_G1_BYTES: u32 = 64;

/// Map a [`GateError`] to its stable numeric code.
pub fn code_for_error(err: &GateError) -> i32 {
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
        // Registry-only errors are never produced by the gate bridge.
        GateError::DuplicatePin(_) | GateError::UnknownCircuit(_) => CODE_BAD_ARGUMENT,
    }
}

#[derive(Default)]
struct State {
    vk_buf: Vec<u8>,
    proof_buf: Vec<u8>,
    inputs_buf: Vec<u8>,
    expected_buf: Vec<u8>,
    g1_in: Vec<u8>,
    g1_out: Vec<u8>,
    gates: [Option<Groth16Gate>; 2],
    expected_counts: [usize; 2],
}

impl State {
    fn buffer_mut(&mut self, slot: u32) -> Option<&mut Vec<u8>> {
        match slot {
            SLOT_VK => Some(&mut self.vk_buf),
            SLOT_PROOF => Some(&mut self.proof_buf),
            SLOT_INPUTS => Some(&mut self.inputs_buf),
            SLOT_EXPECTED => Some(&mut self.expected_buf),
            SLOT_G1_IN => Some(&mut self.g1_in),
            SLOT_G1_OUT => Some(&mut self.g1_out),
            _ => None,
        }
    }

    fn buffer(&self, slot: u32) -> Option<&Vec<u8>> {
        match slot {
            SLOT_VK => Some(&self.vk_buf),
            SLOT_PROOF => Some(&self.proof_buf),
            SLOT_INPUTS => Some(&self.inputs_buf),
            SLOT_EXPECTED => Some(&self.expected_buf),
            SLOT_G1_IN => Some(&self.g1_in),
            SLOT_G1_OUT => Some(&self.g1_out),
            _ => None,
        }
    }
}

fn max_len_for(slot: u32) -> Option<u32> {
    match slot {
        SLOT_VK => Some(MAX_VK_BYTES),
        SLOT_PROOF => Some(MAX_PROOF_BYTES),
        SLOT_INPUTS => Some(MAX_INPUTS_BYTES),
        SLOT_EXPECTED => Some(MAX_SHA_BYTES),
        SLOT_G1_IN => Some(32),
        SLOT_G1_OUT => Some(MAX_G1_BYTES),
        _ => None,
    }
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

/// ABI version (currently `1`).
#[no_mangle]
pub extern "C" fn lec_gate_abi_version() -> u32 {
    ABI_VERSION
}

/// Resize `slot` to `len` zeroed bytes and return the pointer to write into (0 on error).
#[no_mangle]
pub extern "C" fn lec_gate_alloc(slot: u32, len: u32) -> *mut u8 {
    let Some(max) = max_len_for(slot) else {
        return core::ptr::null_mut();
    };
    if len > max {
        return core::ptr::null_mut();
    }
    STATE.with(|cell| {
        let mut st = cell.borrow_mut();
        let Some(buf) = st.buffer_mut(slot) else {
            return core::ptr::null_mut();
        };
        buf.clear();
        buf.resize(len as usize, 0);
        buf.as_mut_ptr()
    })
}

/// Pointer to the current contents of `slot` (for reading outputs); 0 on bad slot.
#[no_mangle]
pub extern "C" fn lec_gate_ptr(slot: u32) -> *const u8 {
    STATE.with(|cell| {
        let st = cell.borrow();
        match st.buffer(slot) {
            Some(b) => b.as_ptr(),
            None => core::ptr::null(),
        }
    })
}

/// Initialize (or re-pin) the gate in `key_slot` (`0` = kind-2 circuit, `1` = kind-8).
///
/// `artifact_kind`: `0` = `VerifyingKey` bytes, `1` = `PreparedVerifyingKey` bytes.
/// Enforces: constant-time SHA-256 pin over the supplied artifact bytes, strict
/// canonical decoding without trailing bytes, subgroup + on-curve checks, non-identity
/// points, `gamma_g2 != delta_g2`, exact public-input count `n_public_inputs`.
///
/// Returns `CODE_OK` (0) or a negative error code.
#[no_mangle]
pub extern "C" fn lec_gate_init(
    key_slot: u32,
    circuit_version: u32,
    n_public_inputs: u32,
    artifact_kind: u32,
) -> i32 {
    if key_slot > 1 {
        return CODE_BAD_ARGUMENT;
    }
    let kind = match artifact_kind {
        0 => PinnedArtifact::VerifyingKey,
        1 => PinnedArtifact::PreparedVerifyingKey,
        _ => return CODE_BAD_ARGUMENT,
    };
    STATE.with(|cell| {
        let mut st = cell.borrow_mut();
        st.gates[key_slot as usize] = None;
        st.expected_counts[key_slot as usize] = 0;

        if st.expected_buf.len() != 32 {
            return CODE_BAD_ARGUMENT;
        }
        let mut expected = [0u8; 32];
        expected.copy_from_slice(&st.expected_buf);
        // Fail closed on an all-zero pin (cannot be a real digest).
        if expected.iter().all(|&b| b == 0) {
            return CODE_PVK_HASH_MISMATCH;
        }
        let vk_bytes = st.vk_buf.clone();
        let built = match kind {
            PinnedArtifact::VerifyingKey => {
                Groth16Gate::from_pinned_vk(circuit_version, &vk_bytes, expected)
            }
            PinnedArtifact::PreparedVerifyingKey => {
                Groth16Gate::from_pinned_pvk(circuit_version, &vk_bytes, expected)
            }
        };
        match built {
            Ok(gate) => {
                if gate.n_public_inputs() != n_public_inputs as usize {
                    return CODE_PUBLIC_INPUT_COUNT_MISMATCH;
                }
                st.expected_counts[key_slot as usize] = n_public_inputs as usize;
                st.gates[key_slot as usize] = Some(gate);
                CODE_OK
            }
            Err(err) => code_for_error(&err),
        }
    })
}

/// Number of public inputs the pinned key in `key_slot` expects (`-1` if uninitialized).
#[no_mangle]
pub extern "C" fn lec_gate_input_count(key_slot: u32) -> i32 {
    if key_slot > 1 {
        return CODE_BAD_ARGUMENT;
    }
    STATE.with(|cell| {
        let st = cell.borrow();
        match &st.gates[key_slot as usize] {
            Some(g) => g.n_public_inputs() as i32,
            None => -1,
        }
    })
}

/// Verify the proof in `SLOT_PROOF` against the public inputs in `SLOT_INPUTS`
/// (`n_public_inputs * 32` canonical LE bytes) using the gate pinned in `key_slot`.
///
/// The count is enforced twice: `n_public_inputs` must equal the pinned key's count
/// and the supplied buffer must be exactly `n_public_inputs * 32` bytes.
#[no_mangle]
pub extern "C" fn lec_gate_verify(key_slot: u32, n_public_inputs: u32) -> i32 {
    if key_slot > 1 {
        return CODE_BAD_ARGUMENT;
    }
    STATE.with(|cell| {
        let st = cell.borrow();
        let Some(gate) = st.gates[key_slot as usize].as_ref() else {
            return CODE_NOT_INITIALIZED;
        };
        let expected_count = n_public_inputs as usize;
        if gate.n_public_inputs() != expected_count || st.expected_counts[key_slot as usize] != expected_count {
            return CODE_PUBLIC_INPUT_COUNT_MISMATCH;
        }
        if expected_count > crate::MAX_PUBLIC_INPUTS {
            return CODE_TOO_MANY_PUBLIC_INPUTS;
        }
        let needed = expected_count.saturating_mul(32);
        if st.inputs_buf.len() != needed {
            return CODE_MALFORMED_PUBLIC_INPUT;
        }
        let mut inputs = Vec::with_capacity(expected_count);
        for i in 0..expected_count {
            let mut chunk = [0u8; 32];
            chunk.copy_from_slice(&st.inputs_buf[i * 32..(i + 1) * 32]);
            inputs.push(chunk);
        }
        match gate.verify(&st.proof_buf, &inputs) {
            Ok(()) => CODE_OK,
            Err(err) => code_for_error(&err),
        }
    })
}

/// Decompress a compressed BN254 G1 point in `SLOT_G1_IN` (32 B) into canonical
/// coordinates `x || y` (2 × 32 B LE) in `SLOT_G1_OUT`.
///
/// Rejects non-canonical encodings, off-curve points, invalid flag bits and the
/// identity point (`CODE_IDENTITY_POINT`). Used by the edge verifier to derive the
/// `cv_x, cv_y` / `rk_x, rk_y` public inputs from the wire action.
#[no_mangle]
pub extern "C" fn lec_gate_decompress_g1() -> i32 {
    STATE.with(|cell| {
        let mut st = cell.borrow_mut();
        if st.g1_in.len() != 32 || st.g1_out.len() != 64 {
            return CODE_BAD_ARGUMENT;
        }
        let bytes = st.g1_in.clone();
        let mut cursor: &[u8] = &bytes;
        let point = match G1Affine::deserialize_compressed(&mut cursor) {
            Ok(p) => p,
            Err(_) => return CODE_INVALID_ENCODING,
        };
        if cursor.len() != 0 {
            return CODE_TRAILING_BYTES;
        }
        // `deserialize_compressed` ran with `Validate::Yes` → on-curve + subgroup already
        // verified; enforce the non-identity gate rule.
        if point.is_zero() {
            return CODE_IDENTITY_POINT;
        }
        let x = point.x.into_bigint().to_bytes_le();
        let y = point.y.into_bigint().to_bytes_le();
        if x.len() != 32 || y.len() != 32 {
            return CODE_BAD_ARGUMENT;
        }
        st.g1_out[..32].copy_from_slice(&x);
        st.g1_out[32..].copy_from_slice(&y);
        CODE_OK
    })
}

// Keep the gate's constant-time SHA-256 pin helper referenced in wasm builds even
// when only the bridge is used (documents the pin path explicitly).
#[allow(dead_code)]
fn _pin_helper_is_used() -> [u8; 32] {
    crate::sha256(b"")
}
