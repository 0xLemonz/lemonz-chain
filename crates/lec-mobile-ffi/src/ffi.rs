//! C-ABI exports for `lec-mobile-ffi` (Android JNI is a thin layer over the same
//! functions). All entry points are panic-safe (`catch_unwind`) and fail-closed:
//! `NULL` / negative return values, never a partial result.
//!
//! No hashing/PoW/Equihash symbols are exported or linked: this crate depends only on
//! OHTTP/HPKE, Ed25519, BLAKE3 (manifest digest) and the `zu` address codec.

use crate::manifest;
use crate::ohttp_ffi::{self, FfiError};
use lec_primitives::address::UnifiedAddress;
use lec_primitives::constants::Network;
use std::panic::{catch_unwind, AssertUnwindSafe};

/// FFI ABI version (`major << 16 | minor << 8 | patch`).
pub const FFI_ABI_VERSION: u32 = 0x0001_0000;

unsafe fn slice_from<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if ptr.is_null() {
        if len == 0 {
            return Some(&[]);
        }
        return None;
    }
    if len > 64 * 1024 * 1024 {
        return None;
    }
    Some(std::slice::from_raw_parts(ptr, len))
}

fn leak_out(bytes: Vec<u8>, out_len: *mut usize) -> *mut u8 {
    let mut boxed = bytes.into_boxed_slice();
    let ptr = boxed.as_mut_ptr();
    let len = boxed.len();
    std::mem::forget(boxed);
    if !out_len.is_null() {
        unsafe {
            *out_len = len;
        }
    }
    ptr
}

fn set_out_len(out_len: *mut usize, v: usize) {
    if !out_len.is_null() {
        unsafe {
            *out_len = v;
        }
    }
}

/// `lec-mobile-ffi` ABI version.
#[no_mangle]
pub extern "C" fn lec_mobile_ffi_version() -> u32 {
    FFI_ABI_VERSION
}

/// Free a buffer returned by any `lec_mobile_ffi_*` function.
///
/// # Safety
/// `ptr` must come from a `lec_mobile_ffi_*` return value with the same `len`.
#[no_mangle]
pub unsafe extern "C" fn lec_mobile_ffi_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let _ = Vec::from_raw_parts(ptr, len, len);
    }));
}

/// Seal one HTTP request into an OHTTP encapsulated request of exactly `bucket` bytes.
///
/// Returns a heap buffer (free with [`lec_mobile_ffi_free`]) and writes its length to
/// `out_len`, or `NULL` on any error (fail-closed).
///
/// # Safety
/// All pointers must reference buffers of the given lengths.
#[no_mangle]
pub unsafe extern "C" fn lec_mobile_ffi_ohttp_seal(
    config_list_hex: *const u8,
    config_list_hex_len: usize,
    bucket: u32,
    method: *const u8,
    method_len: usize,
    authority: *const u8,
    authority_len: usize,
    path: *const u8,
    path_len: usize,
    content_type: *const u8,
    content_type_len: usize,
    payload: *const u8,
    payload_len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    set_out_len(out_len, 0);
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<Vec<u8>, FfiError> {
        let hex_bytes = slice_from(config_list_hex, config_list_hex_len)
            .ok_or(FfiError::new("E-0510", "null config list"))?;
        let hex_str = std::str::from_utf8(hex_bytes)
            .map_err(|_| FfiError::new("E-0510", "config list is not UTF-8"))?;
        let config_list = ohttp_ffi::decode_config_list_hex(hex_str)?;
        let method_s = std::str::from_utf8(
            slice_from(method, method_len).ok_or(FfiError::new("E-0202", "null method"))?,
        )
        .map_err(|_| FfiError::new("E-0202", "method is not UTF-8"))?;
        let authority_s = std::str::from_utf8(
            slice_from(authority, authority_len)
                .ok_or(FfiError::new("E-0202", "null authority"))?,
        )
        .map_err(|_| FfiError::new("E-0202", "authority is not UTF-8"))?;
        let path_s = std::str::from_utf8(
            slice_from(path, path_len).ok_or(FfiError::new("E-0202", "null path"))?,
        )
        .map_err(|_| FfiError::new("E-0202", "path is not UTF-8"))?;
        let ct_s = std::str::from_utf8(
            slice_from(content_type, content_type_len)
                .ok_or(FfiError::new("E-0202", "null content type"))?,
        )
        .map_err(|_| FfiError::new("E-0202", "content type is not UTF-8"))?;
        let body =
            slice_from(payload, payload_len).ok_or(FfiError::new("E-0202", "null payload"))?;
        ohttp_ffi::seal_ohttp_request(
            &config_list,
            bucket as usize,
            method_s,
            authority_s,
            path_s,
            ct_s,
            body,
        )
    }));
    match result {
        Ok(Ok(out)) => leak_out(out, out_len),
        _ => std::ptr::null_mut(),
    }
}

/// Abort the pending OHTTP exchange on the calling thread (`1` if one was cleared).
///
/// Panic-safe; never fails the caller. Mirrors the browser `ohttp_abort_request`.
#[no_mangle]
pub extern "C" fn lec_mobile_ffi_ohttp_abort() -> u32 {
    match catch_unwind(AssertUnwindSafe(ohttp_ffi::abort_ohttp_request)) {
        Ok(true) => 1,
        _ => 0,
    }
}

/// Decapsulate an OHTTP response and render a plain HTTP/1.1 text response.
///
/// # Safety
/// `enc_response` must reference `enc_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn lec_mobile_ffi_ohttp_open(
    enc_response: *const u8,
    enc_len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    set_out_len(out_len, 0);
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<Vec<u8>, FfiError> {
        let resp =
            slice_from(enc_response, enc_len).ok_or(FfiError::new("E-0202", "null response"))?;
        ohttp_ffi::open_ohttp_response(resp)
    }));
    match result {
        Ok(Ok(out)) => leak_out(out, out_len),
        _ => std::ptr::null_mut(),
    }
}

/// Verify a raw 64-byte Ed25519 signature over `message` (strict verification).
/// Returns `0` on success, `-1` on failure.
///
/// # Safety
/// `public_key` is 32 bytes, `signature` is 64 bytes, `message` is `msg_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn lec_mobile_ffi_verify_ed25519(
    public_key: *const u8,
    message: *const u8,
    msg_len: usize,
    signature: *const u8,
) -> i32 {
    let r = catch_unwind(AssertUnwindSafe(|| -> Result<(), FfiError> {
        let pk = slice_from(public_key, 32).ok_or(FfiError::new("E-0510", "null key"))?;
        let sig = slice_from(signature, 64).ok_or(FfiError::new("E-0510", "null sig"))?;
        let msg = slice_from(message, msg_len).ok_or(FfiError::new("E-0510", "null message"))?;
        let mut pk_arr = [0u8; 32];
        pk_arr.copy_from_slice(pk);
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(sig);
        manifest::verify_ed25519(&pk_arr, msg, &sig_arr)
    }));
    match r {
        Ok(Ok(())) => 0,
        _ => -1,
    }
}

/// Verify the pin manifest JSON signature with the pinned root Ed25519 public key.
/// Returns `0` on success, `-1` on any failure (malformed JSON, bad signature).
///
/// # Safety
/// `manifest_json` is `json_len` bytes; `root_pubkey` is 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn lec_mobile_ffi_verify_manifest(
    manifest_json: *const u8,
    json_len: usize,
    root_pubkey: *const u8,
) -> i32 {
    let r = catch_unwind(AssertUnwindSafe(|| -> Result<(), FfiError> {
        let json =
            slice_from(manifest_json, json_len).ok_or(FfiError::new("E-0510", "null manifest"))?;
        let json_str =
            std::str::from_utf8(json).map_err(|_| FfiError::new("E-0510", "manifest not UTF-8"))?;
        let pk = slice_from(root_pubkey, 32).ok_or(FfiError::new("E-0510", "null root key"))?;
        let mut pk_arr = [0u8; 32];
        pk_arr.copy_from_slice(pk);
        manifest::verify_manifest_json(json_str, &pk_arr)?;
        Ok(())
    }));
    match r {
        Ok(Ok(())) => 0,
        _ => -1,
    }
}

/// Validate a canonical `zu...` unified address for a `network_id` byte
/// (`0x4C` mainnet, `0x54` testnet, `0x44` devnet, `0x52` regtest).
/// Returns `0` if valid, `-1` otherwise. Transparent `tu...` addresses are rejected.
///
/// # Safety
/// `addr` must reference `addr_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn lec_mobile_ffi_validate_zu_address(
    addr: *const u8,
    addr_len: usize,
    network_id: u8,
) -> i32 {
    let r = catch_unwind(AssertUnwindSafe(|| -> bool {
        let Some(bytes) = slice_from(addr, addr_len) else {
            return false;
        };
        let Ok(s) = std::str::from_utf8(bytes) else {
            return false;
        };
        let network = match network_id {
            0x4C => Network::Mainnet,
            0x54 => Network::Testnet,
            0x44 => Network::Devnet,
            0x52 => Network::Regtest,
            _ => return false,
        };
        let Ok(hrp) = s.rfind('1').map(|i| &s[..i]).ok_or(()) else {
            return false;
        };
        if !matches!(hrp, "zu" | "zut" | "zud" | "zur") {
            return false;
        }
        UnifiedAddress::parse(s, network).is_ok()
    }));
    match r {
        Ok(true) => 0,
        _ => -1,
    }
}
