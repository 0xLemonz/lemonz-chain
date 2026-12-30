//! Real OHTTP (RFC 9458) encapsulation / decapsulation using `ohttp` HPKE
//! (X25519 + HKDF-SHA256 + ChaCha20Poly1305) and RFC 9292 binary HTTP (`bhttp`),
//! with strict single-frame buckets (`16,384 B` / `32,768 B`) for the Android Cloud
//! Miner control plane.
//!
//! The Kotlin side (`com.lemonz.cloudminer.core.MobileFfi`) calls:
//! * `seal_ohttp_request(encoded_config_list_hex, bucket, method, authority, path,
//!   content_type, payload)` → a single 16,384/32,768-byte encapsulated request;
//! * `open_ohttp_response(enc_response)` → a plain HTTP/1.1 text response
//!   (`HTTP/1.1 <status> <reason>\r\n<headers>\r\n\r\n<body>`).
//!
//! The HPKE client context from `seal` is kept in a process-wide slot (single-flight)
//! until `open` consumes it. Any failure is fail-closed (no plaintext fallback).

use bhttp::{Message as BhttpMessage, Mode as BhttpMode};
use ohttp::hpke::{Aead, Kdf, Kem};
use ohttp::{ClientRequest, ClientResponse, KeyConfig, SymmetricSuite};
use std::cell::RefCell;
use std::io::Cursor;

/// Single-frame buckets accepted by the FFI.
pub const BUCKET_16K: usize = 16_384;
/// Single-frame bucket for 8-action batches.
pub const BUCKET_32K: usize = 32_768;
/// RFC 9458 request overhead (key_id 1 + kem 2 + kdf 2 + aead 2 + enc 32 + tag 16).
pub const OHTTP_REQUEST_OVERHEAD: usize = 55;
/// Length prefix inside padded binary HTTP content.
pub const PAD_PREFIX_BYTES: usize = 4;

/// Fail-closed FFI error (`code` is a stable `E-xxxx` string).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FfiError {
    pub code: &'static str,
    pub message: &'static str,
}

impl FfiError {
    pub const fn new(code: &'static str, message: &'static str) -> Self {
        FfiError { code, message }
    }
}

struct PendingExchange {
    bucket: usize,
    client_response: ClientResponse,
}

// The HPKE client context from `seal_ohttp_request` is held per thread until
// `open_ohttp_response` consumes it (the JNI/Kotlin `ohttpRequest` call runs seal + open on
// the same thread). Keeping it thread-local also isolates concurrent callers/tests.
thread_local! {
    static PENDING: RefCell<Option<PendingExchange>> = const { RefCell::new(None) };
}

fn is_bucket(bucket: usize) -> bool {
    bucket == BUCKET_16K || bucket == BUCKET_32K
}

fn pad_content(body: &[u8], target: usize) -> Result<Vec<u8>, FfiError> {
    if body.len() > u32::MAX as usize {
        return Err(FfiError::new("E-0202", "body length overflow"));
    }
    let needed = PAD_PREFIX_BYTES + body.len();
    if needed > target {
        return Err(FfiError::new("E-0202", "payload exceeds OHTTP bucket"));
    }
    let mut content = vec![0u8; target];
    content[..4].copy_from_slice(&(body.len() as u32).to_le_bytes());
    content[4..4 + body.len()].copy_from_slice(body);
    Ok(content)
}

fn unpad_content(content: &[u8]) -> Result<Vec<u8>, FfiError> {
    if content.len() < PAD_PREFIX_BYTES {
        return Err(FfiError::new("E-0202", "padded content too short"));
    }
    let len = u32::from_le_bytes(content[..4].try_into().unwrap()) as usize;
    if PAD_PREFIX_BYTES + len > content.len() {
        return Err(FfiError::new("E-0202", "padded length exceeds content"));
    }
    let end = PAD_PREFIX_BYTES + len;
    if content[end..].iter().any(|&b| b != 0) {
        return Err(FfiError::new("E-0202", "non-zero OHTTP padding"));
    }
    Ok(content[PAD_PREFIX_BYTES..end].to_vec())
}

fn build_bhttp_request(
    method: &str,
    authority: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
    content_target: usize,
) -> Result<Vec<u8>, FfiError> {
    let mut msg = BhttpMessage::request(
        method.as_bytes().to_vec(),
        b"https".to_vec(),
        if authority.is_empty() {
            b"lec-gateway".to_vec()
        } else {
            authority.as_bytes().to_vec()
        },
        path.as_bytes().to_vec(),
    );
    if !authority.is_empty() {
        msg.put_header(b"host".to_vec(), authority.as_bytes().to_vec());
    }
    if !content_type.is_empty() {
        msg.put_header(b"content-type".to_vec(), content_type.as_bytes().to_vec());
    }
    msg.put_header(b"cache-control".to_vec(), b"no-store".to_vec());
    msg.write_content(pad_content(body, content_target)?);
    let mut out = Vec::new();
    msg.write_bhttp(BhttpMode::KnownLength, &mut out)
        .map_err(|_| FfiError::new("E-0202", "binary HTTP request encode failed"))?;
    Ok(out)
}

fn build_request_exact(
    method: &str,
    authority: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
    desired_plaintext_len: usize,
) -> Result<Vec<u8>, FfiError> {
    let min_content = PAD_PREFIX_BYTES + body.len();
    let header_guess =
        build_bhttp_request(method, authority, path, content_type, body, min_content)?
            .len()
            .saturating_sub(min_content);
    if desired_plaintext_len < header_guess + min_content {
        return Err(FfiError::new(
            "E-0202",
            "request exceeds single-frame bucket",
        ));
    }
    let mut content_target = desired_plaintext_len - header_guess;
    for _ in 0..16 {
        if content_target < min_content {
            return Err(FfiError::new(
                "E-0202",
                "request exceeds single-frame bucket",
            ));
        }
        let pt = build_bhttp_request(method, authority, path, content_type, body, content_target)?;
        if pt.len() == desired_plaintext_len {
            return Ok(pt);
        }
        let diff = desired_plaintext_len as isize - pt.len() as isize;
        let next = content_target as isize + diff;
        if next < 0 {
            return Err(FfiError::new("E-0202", "request padding underflow"));
        }
        content_target = next as usize;
    }
    Err(FfiError::new("E-0202", "request padding did not converge"))
}

/// Decode the hex-encoded `application/ohttp-keys` config list.
pub fn decode_config_list_hex(hex_str: &str) -> Result<Vec<u8>, FfiError> {
    let trimmed = hex_str.trim();
    if trimmed.is_empty() || trimmed.len() % 2 != 0 {
        return Err(FfiError::new("E-0510", "invalid OHTTP config list hex"));
    }
    hex::decode(trimmed).map_err(|_| FfiError::new("E-0510", "invalid OHTTP config list hex"))
}

/// Parse a config list without the hex wrapper (for raw bytes API).
fn client_from_config_list(config_list: &[u8]) -> Result<ClientRequest, FfiError> {
    // Validate the key config list first (fails closed on unknown KEM/AEAD).
    let _ = KeyConfig::decode_list(config_list)
        .map_err(|_| FfiError::new("E-0510", "OHTTP key config decode failed"))?;
    ClientRequest::from_encoded_config_list(config_list)
        .map_err(|_| FfiError::new("E-0510", "OHTTP config unusable"))
}

/// Seal one HTTP request into an OHTTP encapsulated request of exactly `bucket` bytes.
pub fn seal_ohttp_request(
    encoded_config_list: &[u8],
    bucket: usize,
    method: &str,
    authority: &str,
    path: &str,
    content_type: &str,
    payload: &[u8],
) -> Result<Vec<u8>, FfiError> {
    if !is_bucket(bucket) {
        return Err(FfiError::new(
            "E-0201",
            "OHTTP bucket must be 16384 or 32768",
        ));
    }
    if !path.starts_with('/') {
        return Err(FfiError::new("E-0202", "request path must start with /"));
    }
    let desired = bucket
        .checked_sub(OHTTP_REQUEST_OVERHEAD)
        .ok_or(FfiError::new("E-0202", "bucket too small"))?;
    let plaintext = build_request_exact(method, authority, path, content_type, payload, desired)?;
    if plaintext.len() != desired {
        return Err(FfiError::new("E-0202", "request plaintext length mismatch"));
    }
    let client = client_from_config_list(encoded_config_list)?;
    // The `ohttp` client's request is deterministic length for a fixed config/suite:
    // request header 7 + enc 32 + AEAD tag 16.
    let (enc_request, client_response) = client
        .encapsulate(&plaintext)
        .map_err(|_| FfiError::new("E-0510", "OHTTP encapsulation failed"))?;
    if enc_request.len() != bucket {
        return Err(FfiError::new(
            "E-0202",
            "encapsulated request size != bucket",
        ));
    }
    PENDING.with(|slot| {
        *slot.borrow_mut() = Some(PendingExchange {
            bucket,
            client_response,
        });
    });
    Ok(enc_request)
}

/// Abort the pending (sealed but unopened) OHTTP exchange on the calling thread.
///
/// Returns `true` when a pending exchange existed and was cleared. This is the native
/// counterpart of the browser client's `AbortController` / `ohttp_abort_request`:
/// cancellation, `onPause` and failed responses call this so no stale HPKE context
/// stays live. Fail-closed and side-effect free when nothing is pending.
pub fn abort_ohttp_request() -> bool {
    PENDING.with(|slot| slot.borrow_mut().take().is_some())
}

/// Decapsulate an OHTTP response of the same bucket and render a plain HTTP/1.1 text
/// response: `HTTP/1.1 <status> <reason>\r\n<headers>\r\n\r\n<body>`.
pub fn open_ohttp_response(enc_response: &[u8]) -> Result<Vec<u8>, FfiError> {
    if !is_bucket(enc_response.len()) {
        return Err(FfiError::new(
            "E-0201",
            "OHTTP response size is not a bucket",
        ));
    }
    let pending = PENDING
        .with(|slot| slot.borrow_mut().take())
        .ok_or(FfiError::new("E-0202", "no pending OHTTP exchange"))?;
    if pending.bucket != enc_response.len() {
        return Err(FfiError::new(
            "E-0202",
            "OHTTP response bucket != request bucket",
        ));
    }
    let plaintext = pending
        .client_response
        .decapsulate(enc_response)
        .map_err(|_| FfiError::new("E-0202", "OHTTP response decapsulation failed"))?;
    let mut cursor = Cursor::new(plaintext.as_slice());
    let msg = BhttpMessage::read_bhttp(&mut cursor)
        .map_err(|_| FfiError::new("E-0202", "binary HTTP response parse failed"))?;
    let status = msg.control().status().map(|s| s.code()).unwrap_or(500);
    let body = unpad_content(msg.content())?;
    let mut out = Vec::with_capacity(64 + body.len());
    out.extend_from_slice(format!("HTTP/1.1 {status} {}\r\n", reason(status)).as_bytes());
    for f in msg.header().fields() {
        let name = String::from_utf8_lossy(f.name()).to_ascii_lowercase();
        if name == "set-cookie" || name == "x-forwarded-for" || name == "forwarded" {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(f.value());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&body);
    Ok(out)
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

/// Validate that a config list hex is decodable (used by the Kotlin pin check).
pub fn validate_config_list_hex(hex_str: &str) -> Result<(), FfiError> {
    let bytes = decode_config_list_hex(hex_str)?;
    let configs = KeyConfig::decode_list(&bytes)
        .map_err(|_| FfiError::new("E-0510", "OHTTP key config decode failed"))?;
    if configs.is_empty() {
        return Err(FfiError::new("E-0510", "empty OHTTP key config list"));
    }
    // Must contain at least one X25519/HKDF-SHA256/ChaCha20Poly1305 suite.
    let ok = configs.iter().any(|c| {
        c.kem() == Kem::X25519Sha256
            && c.symmetric().contains(&SymmetricSuite::new(
                Kdf::HkdfSha256,
                Aead::ChaCha20Poly1305,
            ))
    });
    if !ok {
        return Err(FfiError::new(
            "E-0510",
            "no supported X25519/HKDF-SHA256/ChaCha20Poly1305 config",
        ));
    }
    Ok(())
}
