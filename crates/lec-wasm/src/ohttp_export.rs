//! Real OHTTP (RFC 9458) request sealing / response opening in WASM for the browser
//! wallet (HPKE — X-Wing or X25519 as advertised — + HKDF-SHA256 + ChaCha20Poly1305,
//! RFC 9292 binary HTTP, strict single-frame buckets 16,384 B / 32,768 B).
//!
//! JS calls `ohttp_seal_request_json(...)` → `{ok, request_id, request_hex}` then POSTs
//! the bytes to the configured relay and calls
//! `ohttp_open_response_json(request_id, enc_response_hex)` → `{ok, status, headers, body_hex}`.
//!
//! Hardened per Agent `#537` / Bob `#538`:
//! * **Concurrent exchanges**: pending HPKE response contexts live in a
//!   `BTreeMap<u32, PendingExchange>` keyed by a monotonic `request_id` (previously a
//!   single `Option` slot silently clobbered the in-flight context of a second request);
//! * **Bounded memory**: at most [`MAX_PENDING_EXCHANGES`] (16) exchanges may be in flight;
//!   opening or dropping an entry removes and discards the `ClientResponse`, whose HPKE
//!   sender context (`AeadKey` / `AeadNonce` / `ExporterSecret`) zeroizes on drop via the
//!   `hpke` crate's `Drop`/`ZeroizeOnDrop` impls;
//! * **No double config decode**: the advertised config list is decoded once in
//!   [`select_key_config`]; optional `key_id` pinning rejects a mismatched list (`E-0510`);
//! * **X-Wing ready**: an advertised `Kem::XWing` config is preferred; the request
//!   overhead is derived from `Kem::n_enc()` (1,143 B vs 55 B for X25519).

use crate::ohttp_support::{
    build_request_exact, is_bucket, open_response_parts, select_key_config, OHTTP_REQUEST_OVERHEAD,
};
use lec_json::JsonValue;
use ohttp::{ClientRequest, ClientResponse};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

/// Maximum number of simultaneously pending OHTTP exchanges kept in WASM memory.
pub const MAX_PENDING_EXCHANGES: usize = 16;

struct PendingExchange {
    bucket: usize,
    client_response: ClientResponse,
}

thread_local! {
    static PENDING: RefCell<BTreeMap<u32, PendingExchange>> =
        const { RefCell::new(BTreeMap::new()) };
    static NEXT_REQUEST_ID: Cell<u32> = const { Cell::new(1) };
}

/// Number of in-flight (sealed but not yet opened) OHTTP exchanges on this thread.
pub fn pending_count() -> usize {
    PENDING.with(|map| map.borrow().len())
}

fn next_request_id() -> Option<u32> {
    NEXT_REQUEST_ID.with(|c| {
        let id = c.get();
        if id == 0 {
            // Counter exhausted (or wrapped): fail closed instead of reusing ids.
            return None;
        }
        c.set(id.wrapping_add(1));
        Some(id)
    })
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
    seal_impl(
        config_list_hex,
        None,
        bucket,
        method,
        authority,
        path,
        content_type,
        payload_hex,
    )
}

/// Seal a request while pinning the gateway `key_id` (fail-closed `E-0510` if the
/// advertised config list does not contain exactly that key id).
#[allow(clippy::too_many_arguments)]
pub fn ohttp_seal_request_pinned_json(
    config_list_hex: &str,
    pinned_key_id: u8,
    bucket: u32,
    method: &str,
    authority: &str,
    path: &str,
    content_type: &str,
    payload_hex: &str,
) -> String {
    seal_impl(
        config_list_hex,
        Some(pinned_key_id),
        bucket,
        method,
        authority,
        path,
        content_type,
        payload_hex,
    )
}

#[allow(clippy::too_many_arguments)]
fn seal_impl(
    config_list_hex: &str,
    pinned_key_id: Option<u8>,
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
    // Decode the config list exactly once; also enforces the optional key_id pin.
    let (mut config, overhead) = match select_key_config(&config_list, pinned_key_id) {
        Ok(v) => v,
        Err((code, msg)) => return err_json(code, msg),
    };
    let Some(payload) = decode_hex(payload_hex) else {
        return err_json("E-0202", "invalid payload hex");
    };
    if !path.starts_with('/') {
        return err_json("E-0202", "request path must start with /");
    }
    if pending_count() >= MAX_PENDING_EXCHANGES {
        return err_json(
            "E-0202",
            "too many pending OHTTP exchanges (max 16) — open or discard in-flight requests",
        );
    }
    let Some(desired) = bucket_usize.checked_sub(overhead) else {
        return err_json("E-0202", "bucket too small");
    };
    let plaintext =
        match build_request_exact(method, authority, path, content_type, &payload, desired) {
            Ok(p) => p,
            Err((code, msg)) => return err_json(code, msg),
        };
    let Ok(client) = ClientRequest::from_config(&mut config) else {
        return err_json("E-0510", "OHTTP config unusable");
    };
    let Ok((enc_request, client_response)) = client.encapsulate(&plaintext) else {
        return err_json("E-0510", "OHTTP encapsulation failed");
    };
    if enc_request.len() != bucket_usize {
        return err_json("E-0202", "encapsulated request size != bucket");
    }
    let Some(request_id) = next_request_id() else {
        return err_json("E-0202", "OHTTP request id space exhausted");
    };
    // Fail-closed insertion: never overwrite an existing in-flight context.
    let inserted = PENDING.with(|map| {
        let mut map = map.borrow_mut();
        if map.len() >= MAX_PENDING_EXCHANGES {
            return false;
        }
        map.insert(
            request_id,
            PendingExchange {
                bucket: bucket_usize,
                client_response,
            },
        );
        true
    });
    if !inserted {
        return err_json(
            "E-0202",
            "too many pending OHTTP exchanges (max 16) — open or discard in-flight requests",
        );
    }
    JsonValue::Object(vec![
        ("ok".to_string(), JsonValue::Bool(true)),
        ("request_id".to_string(), JsonValue::Int(request_id as i128)),
        (
            "request_hex".to_string(),
            JsonValue::Str(hex_of(&enc_request)),
        ),
        ("bucket".to_string(), JsonValue::Int(bucket_usize as i128)),
        (
            "request_overhead".to_string(),
            JsonValue::Int(overhead as i128),
        ),
    ])
    .encode()
}

/// Open a single-frame OHTTP response for the given `request_id` into
/// `{ok, status, headers:[[k,v]], body_hex}`.
pub fn ohttp_open_response_json(request_id: u32, enc_response_hex: &str) -> String {
    let Some(enc_response) = decode_hex(enc_response_hex) else {
        return err_json("E-0202", "invalid response hex");
    };
    if !is_bucket(enc_response.len()) {
        return err_json("E-0201", "OHTTP response size is not a bucket");
    }
    // Remove exactly the pending exchange for this request id; all other in-flight
    // exchanges stay untouched. Dropping on any error path discards (and lets the hpke
    // context zeroize) that one exchange.
    let Some(pending) = PENDING.with(|map| map.borrow_mut().remove(&request_id)) else {
        return err_json("E-0202", "no pending OHTTP exchange for request_id");
    };
    if pending.bucket != enc_response.len() {
        return err_json("E-0202", "OHTTP response bucket != request bucket");
    }
    match open_response_parts(pending.client_response, &enc_response) {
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

/// Abort/discard a pending OHTTP exchange (`#547`): frees its slot and drops the HPKE
/// response context (zeroized on drop). Call this on network timeout/cancel in JS so
/// aborted requests cannot fill the 16-slot pending map until reload. Returns `true` if
/// an exchange with that id was pending.
pub fn ohttp_abort_request(request_id: u32) -> bool {
    PENDING.with(|map| map.borrow_mut().remove(&request_id).is_some())
}

/// Drop all pending exchanges (zeroizes the HPKE contexts on drop). Used by tests and
/// the wallet when the transport route is reconfigured/blocked.
pub fn ohttp_clear_pending() {
    PENDING.with(|map| map.borrow_mut().clear());
}

const _: () = assert!(OHTTP_REQUEST_OVERHEAD == 55);
