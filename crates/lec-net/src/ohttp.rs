//! OHTTP (RFC 9458) encapsulation/decapsulation using HPKE X25519 + HKDF-SHA256 +
//! ChaCha20Poly1305, with RFC 9292 binary HTTP and strict single-frame bucket padding.
//!
//! Uses the `ohttp` and `bhttp` crates (`rust-hpke` backend) for RFC 9458/9292 wire
//! compatibility. The LEC layer adds:
//! * exact 16,384 B / 32,768 B single-frame bucket enforcement (`E-0201` on any other
//!   size for both request and response);
//! * deterministic zero-byte padding inside the encrypted binary HTTP content;
//! * stateless gateway responses (no `Set-Cookie`, no forwarded-for echo, no IP logs).

use crate::error::NetError;
use crate::frame::{is_bucket_size, BucketFrame};
use bhttp::{Message as BhttpMessage, Mode as BhttpMode, StatusCode};
use ohttp::hpke::{Aead, Kdf, Kem};
use ohttp::{ClientRequest, KeyConfig, Server, SymmetricSuite};
use std::io::Cursor;

/// RFC 9458 request overhead for X25519/ChaCha20Poly1305:
/// key_id(1)+kem(2)+kdf(2)+aead(2) + enc(32) + AEAD tag(16) = 55 bytes.
pub const OHTTP_REQUEST_OVERHEAD: usize = 7 + 32 + 16;
/// RFC 9458 response overhead: response_nonce(32 for ChaCha) + AEAD tag(16) = 48.
pub const OHTTP_RESPONSE_OVERHEAD: usize = 32 + 16;
/// Length prefix inside encrypted content: `u32 actual_len || payload || zeros`.
pub const PAD_PREFIX_BYTES: usize = 4;

#[derive(Clone)]
pub struct OhttpKeyBundle {
    pub config: KeyConfig,
    pub encoded_list: Vec<u8>,
}

impl std::fmt::Debug for OhttpKeyBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OhttpKeyBundle")
            .field("key_id", &self.config.key_id())
            .field("kem", &self.config.kem())
            .field("encoded_len", &self.encoded_list.len())
            .finish()
    }
}

/// Generate a fresh X25519/HKDF-SHA256/ChaCha20Poly1305 OHTTP key configuration.
pub fn generate_key_bundle(key_id: u8) -> Result<OhttpKeyBundle, NetError> {
    let suite = SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305);
    let config = KeyConfig::new(key_id, Kem::X25519Sha256, vec![suite])
        .map_err(|_| NetError::Ohttp("key config generation failed"))?;
    let encoded_list = KeyConfig::encode_list(&[&config])
        .map_err(|_| NetError::Ohttp("key config encode failed"))?;
    Ok(OhttpKeyBundle {
        config,
        encoded_list,
    })
}

/// Deterministically derive a key config from 32 bytes of keying material (tests/rotation).
pub fn derive_key_bundle(key_id: u8, ikm: &[u8]) -> Result<OhttpKeyBundle, NetError> {
    let suite = SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305);
    let config = KeyConfig::derive(key_id, Kem::X25519Sha256, vec![suite], ikm)
        .map_err(|_| NetError::Ohttp("key config derive failed"))?;
    let encoded_list = KeyConfig::encode_list(&[&config])
        .map_err(|_| NetError::Ohttp("key config encode failed"))?;
    Ok(OhttpKeyBundle {
        config,
        encoded_list,
    })
}

/// Client-side exchange state after sealing a request (holds HPKE context for response).
pub struct OhttpExchange {
    pub enc_request: Vec<u8>,
    pub bucket: usize,
    client_response: Option<ohttp::ClientResponse>,
}

impl std::fmt::Debug for OhttpExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OhttpExchange")
            .field("bucket", &self.bucket)
            .field("enc_request_len", &self.enc_request.len())
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OhttpHttpRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub bucket: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OhttpHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl OhttpHttpResponse {
    pub fn json(status: u16, body: Vec<u8>) -> Self {
        OhttpHttpResponse {
            status,
            headers: vec![("content-type".into(), "application/json".into())],
            body,
        }
    }

    pub fn error(status: u16, code: &str, message: &str) -> Self {
        let body = format!(
            "{{\"error\":{{\"lec_code\":\"{}\",\"message\":\"{}\"}}}}",
            escape_json(code),
            escape_json(message)
        );
        Self::json(status, body.into_bytes())
    }
}

fn escape_json(s: &str) -> String {
    s.chars()
        .flat_map(|c| match c {
            '"' => "\\\"".chars().collect::<Vec<_>>(),
            '\\' => "\\\\".chars().collect(),
            '\n' => "\\n".chars().collect(),
            '\r' => "\\r".chars().collect(),
            c if (c as u32) < 0x20 => ' '.to_string().chars().collect(),
            c => vec![c],
        })
        .collect()
}

/// Build padded encrypted-content bytes: `len_le32 || body || zero padding`.
fn pad_content(body: &[u8], target: usize) -> Result<Vec<u8>, NetError> {
    if body.len() > u32::MAX as usize {
        return Err(NetError::Ohttp("body length overflow"));
    }
    let needed = PAD_PREFIX_BYTES + body.len();
    if needed > target {
        return Err(NetError::PayloadTooLarge {
            bucket: target,
            needed,
        });
    }
    let mut content = vec![0u8; target];
    content[..4].copy_from_slice(&(body.len() as u32).to_le_bytes());
    content[4..4 + body.len()].copy_from_slice(body);
    Ok(content)
}

/// Validate zero padding and extract the actual body.
fn unpad_content(content: &[u8]) -> Result<Vec<u8>, NetError> {
    if content.len() < PAD_PREFIX_BYTES {
        return Err(NetError::InvalidFrame("padded content shorter than prefix"));
    }
    let len = u32::from_le_bytes(content[..4].try_into().unwrap()) as usize;
    if PAD_PREFIX_BYTES + len > content.len() {
        return Err(NetError::InvalidFrame("padded actual_len exceeds content"));
    }
    let end = PAD_PREFIX_BYTES + len;
    if content[end..].iter().any(|&b| b != 0) {
        return Err(NetError::InvalidFrame("non-zero OHTTP padding"));
    }
    Ok(content[PAD_PREFIX_BYTES..end].to_vec())
}

fn bhttp_request_plaintext(
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    target_content_len: usize,
) -> Result<Vec<u8>, NetError> {
    let mut msg = BhttpMessage::request(
        method.as_bytes().to_vec(),
        b"http".to_vec(),
        b"lec-gateway".to_vec(),
        path.as_bytes().to_vec(),
    );
    for (k, v) in headers {
        // Never allow hop-by-hop/cookie/forwarded headers into OHTTP requests.
        let lk = k.to_ascii_lowercase();
        if lk == "set-cookie"
            || lk == "cookie"
            || lk == "x-forwarded-for"
            || lk == "forwarded"
            || lk == "connection"
        {
            continue;
        }
        msg.put_header(k.as_bytes().to_vec(), v.as_bytes().to_vec());
    }
    msg.put_header(
        b"content-type".to_vec(),
        b"application/octet-stream".to_vec(),
    );
    msg.write_content(pad_content(body, target_content_len)?);
    let mut out = Vec::new();
    msg.write_bhttp(BhttpMode::KnownLength, &mut out)
        .map_err(|_| NetError::Ohttp("binary HTTP request encode failed"))?;
    Ok(out)
}

fn bhttp_response_plaintext(
    response: &OhttpHttpResponse,
    target_content_len: usize,
) -> Result<Vec<u8>, NetError> {
    let status = StatusCode::try_from(resp_status(response.status))
        .map_err(|_| NetError::Ohttp("invalid response status"))?;
    let mut msg = BhttpMessage::response(status);
    for (k, v) in &response.headers {
        let lk = k.to_ascii_lowercase();
        // Strictly stateless: never emit Set-Cookie or echo forwarded client info.
        if lk == "set-cookie" || lk == "x-forwarded-for" || lk == "forwarded" {
            continue;
        }
        msg.put_header(k.as_bytes().to_vec(), v.as_bytes().to_vec());
    }
    msg.write_content(pad_content(&response.body, target_content_len)?);
    let mut out = Vec::new();
    msg.write_bhttp(BhttpMode::KnownLength, &mut out)
        .map_err(|_| NetError::Ohttp("binary HTTP response encode failed"))?;
    Ok(out)
}

fn resp_status(status: u16) -> u16 {
    if status < 200 {
        200
    } else {
        status
    }
}

/// Header length of a binary HTTP message with the same control/headers but empty body.
fn bhttp_request_header_len(
    method: &str,
    path: &str,
    headers: &[(String, String)],
) -> Result<usize, NetError> {
    let mut msg = BhttpMessage::request(
        method.as_bytes().to_vec(),
        b"http".to_vec(),
        b"lec-gateway".to_vec(),
        path.as_bytes().to_vec(),
    );
    for (k, v) in headers {
        let lk = k.to_ascii_lowercase();
        if lk == "set-cookie"
            || lk == "cookie"
            || lk == "x-forwarded-for"
            || lk == "forwarded"
            || lk == "connection"
        {
            continue;
        }
        msg.put_header(k.as_bytes().to_vec(), v.as_bytes().to_vec());
    }
    msg.put_header(
        b"content-type".to_vec(),
        b"application/octet-stream".to_vec(),
    );
    let mut out = Vec::new();
    msg.write_bhttp(BhttpMode::KnownLength, &mut out)
        .map_err(|_| NetError::Ohttp("binary HTTP request header encode failed"))?;
    Ok(out.len())
}

fn bhttp_response_header_len(response: &OhttpHttpResponse) -> Result<usize, NetError> {
    let mut msg = BhttpMessage::response(
        StatusCode::try_from(resp_status(response.status))
            .map_err(|_| NetError::Ohttp("invalid response status"))?,
    );
    for (k, v) in &response.headers {
        let lk = k.to_ascii_lowercase();
        if lk == "set-cookie" || lk == "x-forwarded-for" || lk == "forwarded" {
            continue;
        }
        msg.put_header(k.as_bytes().to_vec(), v.as_bytes().to_vec());
    }
    let mut out = Vec::new();
    msg.write_bhttp(BhttpMode::KnownLength, &mut out)
        .map_err(|_| NetError::Ohttp("binary HTTP response header encode failed"))?;
    Ok(out.len())
}

fn build_request_exact(
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    desired_plaintext_len: usize,
) -> Result<Vec<u8>, NetError> {
    let min_content = PAD_PREFIX_BYTES + body.len();
    let header_guess = bhttp_request_header_len(method, path, headers)?;
    if desired_plaintext_len < header_guess + min_content {
        return Err(NetError::PayloadTooLarge {
            bucket: desired_plaintext_len,
            needed: header_guess + min_content,
        });
    }
    let mut content_target = desired_plaintext_len - header_guess;
    for _ in 0..16 {
        if content_target < min_content {
            return Err(NetError::PayloadTooLarge {
                bucket: desired_plaintext_len,
                needed: PAD_PREFIX_BYTES + body.len(),
            });
        }
        let pt = bhttp_request_plaintext(method, path, headers, body, content_target)?;
        if pt.len() == desired_plaintext_len {
            return Ok(pt);
        }
        let diff = desired_plaintext_len as isize - pt.len() as isize;
        let next = content_target as isize + diff;
        if next < 0 {
            return Err(NetError::PayloadTooLarge {
                bucket: desired_plaintext_len,
                needed: header_guess + min_content,
            });
        }
        content_target = next as usize;
    }
    Err(NetError::Ohttp("request padding did not converge"))
}

fn build_response_exact(
    response: &OhttpHttpResponse,
    desired_plaintext_len: usize,
) -> Result<Vec<u8>, NetError> {
    let min_content = PAD_PREFIX_BYTES + response.body.len();
    let header_guess = bhttp_response_header_len(response)?;
    if desired_plaintext_len < header_guess + min_content {
        return Err(NetError::PayloadTooLarge {
            bucket: desired_plaintext_len,
            needed: header_guess + min_content,
        });
    }
    let mut content_target = desired_plaintext_len - header_guess;
    for _ in 0..16 {
        if content_target < min_content {
            return Err(NetError::PayloadTooLarge {
                bucket: desired_plaintext_len,
                needed: header_guess + min_content,
            });
        }
        let pt = bhttp_response_plaintext(response, content_target)?;
        if pt.len() == desired_plaintext_len {
            return Ok(pt);
        }
        let diff = desired_plaintext_len as isize - pt.len() as isize;
        let next = content_target as isize + diff;
        if next < 0 {
            return Err(NetError::PayloadTooLarge {
                bucket: desired_plaintext_len,
                needed: header_guess + min_content,
            });
        }
        content_target = next as usize;
    }
    Err(NetError::Ohttp("response padding did not converge"))
}

/// Seal an HTTP request body/path/headers into an OHTTP encapsulated request of
/// exactly `bucket` bytes. Payload is re-padded with zero bytes inside the encrypted
/// binary HTTP content (no fragmentation, no exact payload-size leak).
pub fn seal_http_request(
    pinned_config_list: &[u8],
    bucket: usize,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<OhttpExchange, NetError> {
    if !is_bucket_size(bucket) {
        return Err(NetError::InvalidFrameSize { got: bucket });
    }
    let desired_plaintext =
        bucket
            .checked_sub(OHTTP_REQUEST_OVERHEAD)
            .ok_or(NetError::PayloadTooLarge {
                bucket,
                needed: bucket,
            })?;
    let plaintext = build_request_exact(method, path, headers, body, desired_plaintext)?;
    if plaintext.len() != desired_plaintext {
        return Err(NetError::Ohttp("request plaintext length mismatch"));
    }
    let client = ClientRequest::from_encoded_config_list(pinned_config_list)
        .map_err(|_| NetError::Ohttp("pinned config decode failed"))?;
    let (enc_request, client_response) = client
        .encapsulate(&plaintext)
        .map_err(|_| NetError::Ohttp("encapsulation failed"))?;
    if enc_request.len() != bucket {
        return Err(NetError::Ohttp("encapsulated request size != bucket"));
    }
    Ok(OhttpExchange {
        enc_request,
        bucket,
        client_response: Some(client_response),
    })
}

/// Seal a pre-built padded `BucketFrame` into an OHTTP request of the *same exact*
/// bucket size. Payload is taken from the frame without its zero padding, re-padded
/// inside the encrypted binary HTTP content (no outer size leak beyond the bucket).
pub fn seal_frame(
    pinned_config_list: &[u8],
    frame: &BucketFrame,
    path: &str,
) -> Result<OhttpExchange, NetError> {
    seal_http_request(
        pinned_config_list,
        frame.bucket,
        "POST",
        path,
        &[],
        &frame.payload,
    )
}

/// Open an OHTTP response of the same exact bucket size into an HTTP response.
pub fn open_http_response(
    mut exchange: OhttpExchange,
    enc_response: &[u8],
) -> Result<OhttpHttpResponse, NetError> {
    if !is_bucket_size(enc_response.len()) {
        return Err(NetError::InvalidFrameSize {
            got: enc_response.len(),
        });
    }
    if enc_response.len() != exchange.bucket {
        return Err(NetError::Ohttp("response bucket != request bucket"));
    }
    let plaintext = exchange
        .client_response
        .take()
        .ok_or(NetError::Ohttp("exchange already consumed"))?
        .decapsulate(enc_response)
        .map_err(|_| NetError::Ohttp("response decapsulation failed"))?;
    parse_bhttp_response(&plaintext)
}

/// Open an OHTTP response of the same exact bucket size back into `(kind, payload)`.
pub fn open_frame(
    mut exchange: OhttpExchange,
    enc_response: &[u8],
) -> Result<(u8, Vec<u8>), NetError> {
    if !is_bucket_size(enc_response.len()) {
        return Err(NetError::InvalidFrameSize {
            got: enc_response.len(),
        });
    }
    if enc_response.len() != exchange.bucket {
        return Err(NetError::Ohttp("response bucket != request bucket"));
    }
    let plaintext = exchange
        .client_response
        .take()
        .ok_or(NetError::Ohttp("exchange already consumed"))?
        .decapsulate(enc_response)
        .map_err(|_| NetError::Ohttp("response decapsulation failed"))?;
    parse_bhttp_frame(&plaintext, exchange.bucket)
}

fn parse_bhttp_frame(plaintext: &[u8], _bucket: usize) -> Result<(u8, Vec<u8>), NetError> {
    let mut cursor = Cursor::new(plaintext);
    let msg = BhttpMessage::read_bhttp(&mut cursor)
        .map_err(|_| NetError::Ohttp("binary HTTP parse failed"))?;
    let content = unpad_content(msg.content())?;
    if content.is_empty() {
        return Err(NetError::InvalidFrame("empty OHTTP payload"));
    }
    let kind = content[0];
    Ok((kind, content[1..].to_vec()))
}

/// OHTTP gateway endpoint: decapsulates a bucket-framed request, invokes `handler`, and
/// returns a response sealed in the same bucket. Stateless (no cookies/logs).
pub struct OhttpGateway {
    server: Server,
    encoded_list: Vec<u8>,
}

impl OhttpGateway {
    pub fn new(bundle: OhttpKeyBundle) -> Result<Self, NetError> {
        let server =
            Server::new(bundle.config).map_err(|_| NetError::Ohttp("gateway key setup failed"))?;
        Ok(OhttpGateway {
            server,
            encoded_list: bundle.encoded_list,
        })
    }

    pub fn encoded_config_list(&self) -> &[u8] {
        &self.encoded_list
    }

    /// Handle one encapsulated request (must be exactly 16,384 or 32,768 B).
    pub fn handle<F>(&self, enc_request: &[u8], handler: F) -> Result<Vec<u8>, NetError>
    where
        F: FnOnce(OhttpHttpRequest) -> OhttpHttpResponse,
    {
        if !is_bucket_size(enc_request.len()) {
            return Err(NetError::InvalidFrameSize {
                got: enc_request.len(),
            });
        }
        let bucket = enc_request.len();
        let (plaintext, server_response) = self
            .server
            .decapsulate(enc_request)
            .map_err(|_| NetError::Ohttp("request decapsulation failed"))?;
        let mut cursor = Cursor::new(&plaintext[..]);
        let msg = BhttpMessage::read_bhttp(&mut cursor)
            .map_err(|_| NetError::Ohttp("binary HTTP request parse failed"))?;
        let method = msg
            .control()
            .method()
            .map(|m| String::from_utf8_lossy(m).to_string())
            .unwrap_or_default();
        let path = msg
            .control()
            .path()
            .map(|p| String::from_utf8_lossy(p).to_string())
            .unwrap_or_default();
        let headers: Vec<(String, String)> = msg
            .header()
            .fields()
            .iter()
            .map(|f| {
                (
                    String::from_utf8_lossy(f.name()).to_ascii_lowercase(),
                    String::from_utf8_lossy(f.value()).to_string(),
                )
            })
            .collect();
        let body = unpad_content(msg.content())?;
        let req = OhttpHttpRequest {
            method,
            path,
            headers,
            body,
            bucket,
        };
        let mut response = handler(req);
        response.headers.retain(|(k, _)| {
            let lk = k.to_ascii_lowercase();
            lk != "set-cookie" && lk != "x-forwarded-for" && lk != "forwarded"
        });
        // Statelessness headers on every response.
        if !response
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("cache-control"))
        {
            response
                .headers
                .push(("cache-control".into(), "no-store".into()));
        }
        let desired_plaintext =
            bucket
                .checked_sub(OHTTP_RESPONSE_OVERHEAD)
                .ok_or(NetError::PayloadTooLarge {
                    bucket,
                    needed: bucket,
                })?;
        match build_response_exact(&response, desired_plaintext) {
            Ok(pt) => {
                let sealed = server_response
                    .encapsulate(&pt)
                    .map_err(|_| NetError::Ohttp("response encapsulation failed"))?;
                if sealed.len() != bucket {
                    return Err(NetError::Ohttp("encapsulated response size != bucket"));
                }
                Ok(sealed)
            }
            Err(_) => {
                // Response exceeds the bucket: return a padded 413 in the same bucket.
                let err = OhttpHttpResponse::json(
                    413,
                    format!(
                        "{{\"error\":{{\"lec_code\":\"E-0201\",\"message\":\"response exceeds {} byte single-frame bucket\"}}}}",
                        bucket
                    )
                    .into_bytes(),
                );
                let pt = build_response_exact(&err, desired_plaintext)
                    .map_err(|_| NetError::Ohttp("response error does not fit bucket"))?;
                let sealed = server_response
                    .encapsulate(&pt)
                    .map_err(|_| NetError::Ohttp("error response encapsulation failed"))?;
                if sealed.len() != bucket {
                    return Err(NetError::Ohttp("error response bucket mismatch"));
                }
                Ok(sealed)
            }
        }
    }
}

/// Convert a sealed binary HTTP response into `(status, headers, body)` (helper for
/// clients directly talking to the OHTTP gateway).
pub fn parse_bhttp_response(plaintext: &[u8]) -> Result<OhttpHttpResponse, NetError> {
    let mut cursor = Cursor::new(plaintext);
    let msg = BhttpMessage::read_bhttp(&mut cursor)
        .map_err(|_| NetError::Ohttp("binary HTTP response parse failed"))?;
    let status = msg.control().status().map(|s| s.code()).unwrap_or(500);
    let headers = msg
        .header()
        .fields()
        .iter()
        .map(|f| {
            (
                String::from_utf8_lossy(f.name()).to_ascii_lowercase(),
                String::from_utf8_lossy(f.value()).to_string(),
            )
        })
        .collect();
    let body = unpad_content(msg.content())?;
    Ok(OhttpHttpResponse {
        status,
        headers,
        body,
    })
}
