//! Shared OHTTP/bhttp helpers for the WASM export.

use bhttp::{Message as BhttpMessage, Mode as BhttpMode};
use ohttp::ClientResponse;
use std::io::Cursor;

pub const BUCKET_16K: usize = 16_384;
pub const BUCKET_32K: usize = 32_768;
pub const OHTTP_REQUEST_OVERHEAD: usize = 55;
pub const PAD_PREFIX_BYTES: usize = 4;

pub fn is_bucket(bucket: usize) -> bool {
    bucket == BUCKET_16K || bucket == BUCKET_32K
}

fn pad_content(body: &[u8], target: usize) -> Result<Vec<u8>, (&'static str, &'static str)> {
    let needed = PAD_PREFIX_BYTES + body.len();
    if needed > target {
        return Err(("E-0202", "payload exceeds OHTTP bucket"));
    }
    let mut content = vec![0u8; target];
    content[..4].copy_from_slice(&(body.len() as u32).to_le_bytes());
    content[4..4 + body.len()].copy_from_slice(body);
    Ok(content)
}

fn unpad_content(content: &[u8]) -> Result<Vec<u8>, (&'static str, &'static str)> {
    if content.len() < PAD_PREFIX_BYTES {
        return Err(("E-0202", "padded content too short"));
    }
    let len = u32::from_le_bytes(content[..4].try_into().unwrap()) as usize;
    if PAD_PREFIX_BYTES + len > content.len() {
        return Err(("E-0202", "padded length exceeds content"));
    }
    let end = PAD_PREFIX_BYTES + len;
    if content[end..].iter().any(|&b| b != 0) {
        return Err(("E-0202", "non-zero OHTTP padding"));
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
) -> Result<Vec<u8>, (&'static str, &'static str)> {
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
        .map_err(|_| ("E-0202", "binary HTTP request encode failed"))?;
    Ok(out)
}

/// Build a binary-HTTP request padded so the whole plaintext is exactly
/// `desired_plaintext_len` bytes (bucket minus OHTTP overhead).
pub fn build_request_exact(
    method: &str,
    authority: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
    desired_plaintext_len: usize,
) -> Result<Vec<u8>, (&'static str, &'static str)> {
    let min_content = PAD_PREFIX_BYTES + body.len();
    let header_guess =
        build_bhttp_request(method, authority, path, content_type, body, min_content)?
            .len()
            .saturating_sub(min_content);
    if desired_plaintext_len < header_guess + min_content {
        return Err(("E-0202", "request exceeds single-frame bucket"));
    }
    let mut content_target = desired_plaintext_len - header_guess;
    for _ in 0..16 {
        if content_target < min_content {
            return Err(("E-0202", "request exceeds single-frame bucket"));
        }
        let pt = build_bhttp_request(method, authority, path, content_type, body, content_target)?;
        if pt.len() == desired_plaintext_len {
            return Ok(pt);
        }
        let diff = desired_plaintext_len as isize - pt.len() as isize;
        let next = content_target as isize + diff;
        if next < 0 {
            return Err(("E-0202", "request padding underflow"));
        }
        content_target = next as usize;
    }
    Err(("E-0202", "request padding did not converge"))
}

/// Decapsulate + parse a binary-HTTP response into `(status, headers, body)`.
pub type OpenResult = Result<(u16, Vec<(String, String)>, Vec<u8>), (&'static str, &'static str)>;

pub fn open_response_parts(client_response: ClientResponse, enc_response: &[u8]) -> OpenResult {
    let plaintext = client_response
        .decapsulate(enc_response)
        .map_err(|_| ("E-0202", "OHTTP response decapsulation failed"))?;
    let mut cursor = Cursor::new(plaintext.as_slice());
    let msg = BhttpMessage::read_bhttp(&mut cursor)
        .map_err(|_| ("E-0202", "binary HTTP response parse failed"))?;
    let status = msg.control().status().map(|s| s.code()).unwrap_or(500);
    let body = unpad_content(msg.content())?;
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
        .filter(|(k, _)| k != "set-cookie" && k != "x-forwarded-for" && k != "forwarded")
        .collect();
    Ok((status, headers, body))
}
