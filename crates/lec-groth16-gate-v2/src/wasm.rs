//! `wasm32` C-ABI bridge for `lec_groth16_gate_v2.wasm` — a single scratch buffer and
//! one bundle-level export (`verify_lecs2`).
//!
//! ```js
//! const ptr = wasm.lec_gate_v2_alloc(bundle.length);
//! new Uint8Array(wasm.memory.buffer, ptr, bundle.length).set(bundle);
//! const code = wasm.verify_lecs2(bundle.length);   // 0 = OK, negative = reject
//! ```
//!
//! The v1 gate bridge (`lec_gate_*` in `lec_groth16_gate.wasm`) is not modified.

use crate::{verify_lecs2_bundle, ABI_VERSION, CODE_BAD_ARGUMENT, MAX_BUNDLE_BYTES};
use std::cell::RefCell;

thread_local! {
    static BUNDLE_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// ABI version (currently `1`).
#[no_mangle]
pub extern "C" fn lec_gate_v2_abi_version() -> u32 {
    ABI_VERSION
}

/// Resize the bundle buffer to `len` zeroed bytes and return a pointer to write into
/// (null when `len == 0` or `len > 1252`).
#[no_mangle]
pub extern "C" fn lec_gate_v2_alloc(len: u32) -> *mut u8 {
    if len == 0 || len as usize > MAX_BUNDLE_BYTES {
        return core::ptr::null_mut();
    }
    BUNDLE_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.clear();
        buf.resize(len as usize, 0);
        buf.as_mut_ptr()
    })
}

/// Pointer to the current bundle buffer contents (0 when empty).
#[no_mangle]
pub extern "C" fn lec_gate_v2_ptr() -> *const u8 {
    BUNDLE_BUF.with(|cell| {
        let buf = cell.borrow();
        if buf.is_empty() {
            core::ptr::null()
        } else {
            buf.as_ptr()
        }
    })
}

/// `verify_lecs2(len)` — verify the `len`-byte `LECS2` bundle in the bridge buffer
/// (parse + v2 policy + 7-point Groth16 gate against embedded `vk2_v2` / `vk8_v2`).
/// Returns `0` on success or a negative stable error code (see `src/lib.rs`).
#[no_mangle]
pub extern "C" fn verify_lecs2(len: u32) -> i32 {
    BUNDLE_BUF.with(|cell| {
        let buf = cell.borrow();
        if len as usize != buf.len() || buf.is_empty() || buf.len() > MAX_BUNDLE_BYTES {
            return CODE_BAD_ARGUMENT;
        }
        verify_lecs2_bundle(&buf)
    })
}

/// `lec_gate_v2_verify_lecs2(len)` — alias of [`verify_lecs2`].
#[no_mangle]
pub extern "C" fn lec_gate_v2_verify_lecs2(len: u32) -> i32 {
    verify_lecs2(len)
}

/// Expected public-input count of the pinned v2 circuit for `kind` (`2 → 10`,
/// `8 → 34`, anything else `-14`).
#[no_mangle]
pub extern "C" fn lec_gate_v2_input_count(kind: u32) -> i32 {
    match kind {
        2 => 10,
        8 => 34,
        _ => CODE_BAD_ARGUMENT,
    }
}
