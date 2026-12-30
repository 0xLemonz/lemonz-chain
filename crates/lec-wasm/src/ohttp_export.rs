//! Real OHTTP (RFC 9458) request sealing / response opening in WASM for the browser
//! wallet (HPKE X25519 + HKDF-SHA256 + ChaCha20Poly1305, RFC 9292 binary HTTP,
//! strict single-frame buckets 16,384 B / 32,768 B).
//!
//! JS calls `ohttp_seal_request_json(...)` → `{ok, request_hex}` then POSTs the bytes
//! to the configured relay and calls `ohttp_open_response_json(enc_response_hex)` →
//! `{ok, status, headers, body_hex}`. The HPKE response context stays inside WASM
//! memory; any failure is fail-closed.

use crate::ohttp_support::{
    build_request_exact, is_bucket, open_response_parts, OHTTP_REQUEST_OVERHEAD,
};
use lec_json::JsonValue;
use ohttp::{ClientRequest, ClientResponse, KeyConfig};
use std::cell::RefCell;

thread_local! {
    static PENDING: RefCell<Option<(usize, ClientResponse)>> = const { RefCell::new(None) };
}

fn hex_of(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let t = s.trim();
    if t.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(t.len() / 2);
    let b = t.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Some(out)
}

fn err_json(code: &str, message: &str) -> String {
    JsonValue::Object(vec![
        ("ok".to_string(), JsonValue::Bool(false)),
        ("code".to_string(), JsonValue::Str(code.to_string())),
        ("message".to_string(), JsonValue::Str(message.to_string())),
    ])
    .encode()
}

/// Seal an HTTP request into a single-frame OHTTP encapsulated request.
/// `config_list_hex` is the pinned `application/ohttp-keys` list (hex).
#[allow(clippy::too_many_arguments)]
pub fn ohttp_seal_request_json(
    config_list_hex: &str,
    bucket: u32,
    method: &str,
    authority: &str,
    path: &str,
    content_type: &str,
    payload_hex: &str,
) -> String {
    let bucket_usize = bucket as usize;
    if !is_bucket(bucket_usize) {
        return err_json("E-0201", "OHTTP bucket must be 16384 or 32768");
    }
    let Some(config_list) = decode_hex(config_list_hex) else {
        return err_json("E-0510", "invalid OHTTP config list hex");
    };
    if KeyConfig::decode_list(&config_list).is_err() {
        return err_json("E-0510", "OHTTP key config decode failed");
    }
    let Some(payload) = decode_hex(payload_hex) else {
        return err_json("E-0202", "invalid payload hex");
    };
    if !path.starts_with('/') {
        return err_json("E-0202", "request path must start with /");
    }
    let Some(desired) = bucket_usize.checked_sub(OHTTP_REQUEST_OVERHEAD) else {
        return err_json("E-0202", "bucket too small");
    };
    let plaintext =
        match build_request_exact(method, authority, path, content_type, &payload, desired) {
            Ok(p) => p,
            Err((code, msg)) => return err_json(code, msg),
        };
    let Ok(client) = ClientRequest::from_encoded_config_list(&config_list) else {
        return err_json("E-0510", "OHTTP config unusable");
    };
    let Ok((enc_request, client_response)) = client.encapsulate(&plaintext) else {
        return err_json("E-0510", "OHTTP encapsulation failed");
    };
    if enc_request.len() != bucket_usize {
        return err_json("E-0202", "encapsulated request size != bucket");
    }
    PENDING.with(|slot| {
        *slot.borrow_mut() = Some((bucket_usize, client_response));
    });
    JsonValue::Object(vec![
        ("ok".to_string(), JsonValue::Bool(true)),
        (
            "request_hex".to_string(),
            JsonValue::Str(hex_of(&enc_request)),
        ),
        ("bucket".to_string(), JsonValue::Int(bucket_usize as i128)),
        (
            "request_overhead".to_string(),
            JsonValue::Int(OHTTP_REQUEST_OVERHEAD as i128),
        ),
    ])
    .encode()
}

/// Open a single-frame OHTTP response into `{ok, status, headers:[[k,v]], body_hex}`.
pub fn ohttp_open_response_json(enc_response_hex: &str) -> String {
    let Some(enc_response) = decode_hex(enc_response_hex) else {
        return err_json("E-0202", "invalid response hex");
    };
    if !is_bucket(enc_response.len()) {
        return err_json("E-0201", "OHTTP response size is not a bucket");
    }
    let Some((bucket, client_response)) = PENDING.with(|slot| slot.borrow_mut().take()) else {
        return err_json("E-0202", "no pending OHTTP exchange");
    };
    if bucket != enc_response.len() {
        return err_json("E-0202", "OHTTP response bucket != request bucket");
    }
    match open_response_parts(client_response, &enc_response) {
        Ok((status, headers, body)) => JsonValue::Object(vec![
            ("ok".to_string(), JsonValue::Bool(true)),
            ("status".to_string(), JsonValue::Int(status as i128)),
            (
                "headers".to_string(),
                JsonValue::Array(
                    headers
                        .into_iter()
                        .map(|(k, v)| JsonValue::Array(vec![JsonValue::Str(k), JsonValue::Str(v)]))
                        .collect(),
                ),
            ),
            ("body_hex".to_string(), JsonValue::Str(hex_of(&body))),
        ])
        .encode(),
        Err((code, msg)) => err_json(code, msg),
    }
}
