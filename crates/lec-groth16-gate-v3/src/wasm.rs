//! `wasm32` C-ABI bridge for `lec_groth16_gate_v3.wasm` — one bundle scratch buffer,
//! one 32-byte auxiliary buffer (genesis hash for `verify_lecm3`), and the bundle-level
//! exports.
//!
//! ```js
//! const ptr = wasm.lec_gate_v3_alloc(bundle.length);
//! new Uint8Array(wasm.memory.buffer, ptr, bundle.length).set(bundle);
//! const code = wasm.verify_lecs3(bundle.length);   // 0 = OK, negative = reject
//!
//! const aux = wasm.lec_gate_v3_aux_alloc(32);
//! new Uint8Array(wasm.memory.buffer, aux, 32).set(genesisHash);
//! const code2 = wasm.verify_lecm3(bundle.length);  // 0 = OK, negative = reject
//! ```
//!
//! The v1/v2 gate bridges are not modified.

use crate::{
    verify_lecm3_bundle, verify_lecs3_bundle, verify_mint_note_bundle, ABI_VERSION, AUX_BYTES,
    CODE_BAD_ARGUMENT, MAX_BUNDLE_BYTES,
};
use std::cell::RefCell;

struct Buffers {
    bundle: Vec<u8>,
    aux: [u8; AUX_BYTES],
    aux_set: bool,
}

thread_local! {
    static BUFFERS: RefCell<Buffers> = const {
        RefCell::new(Buffers {
            bundle: Vec::new(),
            aux: [0u8; AUX_BYTES],
            aux_set: false,
        })
    };
}

/// ABI version (currently `1`).
#[no_mangle]
pub extern "C" fn lec_gate_v3_abi_version() -> u32 {
    ABI_VERSION
}

/// Resize the bundle buffer to `len` zeroed bytes and return a pointer to write into
/// (null when `len == 0` or `len > 512`).
#[no_mangle]
pub extern "C" fn lec_gate_v3_alloc(len: u32) -> *mut u8 {
    if len == 0 || len as usize > MAX_BUNDLE_BYTES {
        return core::ptr::null_mut();
    }
    BUFFERS.with(|cell| {
        let mut b = cell.borrow_mut();
        b.bundle.clear();
        b.bundle.resize(len as usize, 0);
        b.bundle.as_mut_ptr()
    })
}

/// Pointer to the current bundle buffer contents (null when empty).
#[no_mangle]
pub extern "C" fn lec_gate_v3_ptr() -> *const u8 {
    BUFFERS.with(|cell| {
        let b = cell.borrow();
        if b.bundle.is_empty() {
            core::ptr::null()
        } else {
            b.bundle.as_ptr()
        }
    })
}

/// `verify_lecs3(len)` — verify the `len`-byte `LECS3` bundle in the bridge buffer
/// (parse + v3 policy + 7-point Groth16 gate against embedded `vk2_v3`).
/// Returns `0` on success or a negative stable error code (see `src/lib.rs`).
#[no_mangle]
pub extern "C" fn verify_lecs3(len: u32) -> i32 {
    BUFFERS.with(|cell| {
        let b = cell.borrow();
        if len as usize != b.bundle.len()
            || b.bundle.is_empty()
            || b.bundle.len() > MAX_BUNDLE_BYTES
        {
            return CODE_BAD_ARGUMENT;
        }
        verify_lecs3_bundle(&b.bundle)
    })
}

/// `lec_gate_v3_verify_lecs3(len)` — alias of [`verify_lecs3`].
#[no_mangle]
pub extern "C" fn lec_gate_v3_verify_lecs3(len: u32) -> i32 {
    verify_lecs3(len)
}

/// Prepare the 32-byte auxiliary buffer (genesis hash for `verify_lecm3`) and return a
/// pointer to write into; null when `len != 32`.
#[no_mangle]
pub extern "C" fn lec_gate_v3_aux_alloc(len: u32) -> *mut u8 {
    if len as usize != AUX_BYTES {
        return core::ptr::null_mut();
    }
    BUFFERS.with(|cell| {
        let mut b = cell.borrow_mut();
        b.aux = [0u8; AUX_BYTES];
        b.aux_set = true;
        b.aux.as_mut_ptr()
    })
}

/// Pointer to the auxiliary buffer.
#[no_mangle]
pub extern "C" fn lec_gate_v3_aux_ptr() -> *const u8 {
    BUFFERS.with(|cell| cell.borrow().aux.as_ptr())
}

/// `verify_lecm3(len)` — verify the `len`-byte `LECM3` faucet mint bundle in the
/// bundle buffer against the genesis hash written via `lec_gate_v3_aux_alloc(32)`.
/// Returns `0` on success or a negative stable error code.
#[no_mangle]
pub extern "C" fn verify_lecm3(len: u32) -> i32 {
    BUFFERS.with(|cell| {
        let b = cell.borrow();
        if len as usize != b.bundle.len()
            || b.bundle.is_empty()
            || b.bundle.len() > MAX_BUNDLE_BYTES
        {
            return CODE_BAD_ARGUMENT;
        }
        if !b.aux_set {
            return CODE_BAD_ARGUMENT;
        }
        verify_lecm3_bundle(&b.bundle, &b.aux)
    })
}

/// `lec_gate_v3_verify_lecm3(len)` — alias of [`verify_lecm3`].
#[no_mangle]
pub extern "C" fn lec_gate_v3_verify_lecm3(len: u32) -> i32 {
    verify_lecm3(len)
}

/// `verify_mint_note(len)` — verify the `len`-byte (exactly 264 B) embedded `LECMA1`
/// `MintNoteCircuit` bundle in the bridge buffer against the embedded pinned
/// `vk_mint_v3` (public inputs `[domain_mint, asset_id, pool_in, ext, cm_out_0,
/// cm_out_1]`; the `ext_mint(...)` binding / asset / supply policy is enforced by the
/// cloud LECMA1 policy). Returns `0` on success or a negative stable error code.
#[no_mangle]
pub extern "C" fn verify_mint_note(len: u32) -> i32 {
    BUFFERS.with(|cell| {
        let b = cell.borrow();
        if len as usize != b.bundle.len()
            || b.bundle.is_empty()
            || b.bundle.len() > MAX_BUNDLE_BYTES
        {
            return CODE_BAD_ARGUMENT;
        }
        verify_mint_note_bundle(&b.bundle)
    })
}

/// `lec_gate_v3_verify_mint_note(len)` — alias of [`verify_mint_note`].
#[no_mangle]
pub extern "C" fn lec_gate_v3_verify_mint_note(len: u32) -> i32 {
    verify_mint_note(len)
}

/// Expected public-input count of the pinned v3 circuit for `slot` (`0 → 10`,
/// `1 → 6`, anything else `-14`).
#[no_mangle]
pub extern "C" fn lec_gate_v3_input_count(slot: u32) -> i32 {
    match slot {
        0 => 10,
        1 => 6,
        _ => CODE_BAD_ARGUMENT,
    }
}
