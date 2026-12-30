//! Shared OHTTP/bhttp helpers for the WASM export.
//!
//! Hardened per Agent `#537` / Bob `#538`:
//! * the advertised `application/ohttp-keys` list is decoded **exactly once** via
//!   [`select_key_config`] (no double `KeyConfig::decode_list` + `from_encoded_config_list`);
//! * optional **key_id pinning** (fail-closed `E-0510` on mismatch) and X-Wing KEM readiness
//!   (`Kem::XWing` preferred when advertised, with dynamic request overhead
//!   `7 + kem.n_enc() + 16`);
//! * binary-HTTP response parsing rejects **trailing bytes** after the HPO message and
//!   **non-response frames** instead of manufacturing a fake `HTTP 500`;
//! * response headers that can leak client IPs or set cookies are stripped completely.

use bhttp::{Message as BhttpMessage, Mode as BhttpMode};
use ohttp::hpke::Kem;
use ohttp::{ClientResponse, KeyConfig};
use std::io::Cursor;

pub const BUCKET_16K: usize = 16_384;
pub const BUCKET_32K: usize = 32_768;
/// RFC 9458 fixed request header (`key_id` 1 + KEM 2 + KDF 2 + AEAD 2 = 7 B) plus the
/// AEAD tag (16 B). The KEM's encapsulated key length (`Kem::n_enc`) is added per config.
pub const OHTTP_FIXED_REQUEST_OVERHEAD: usize = 7 + 16;
/// Legacy X25519(SHA-256) request overhead: `7 + 32 + 16 = 55` bytes.
pub const OHTTP_REQUEST_OVERHEAD: usize = 55;
pub const PAD_PREFIX_BYTES: usize = 4;

/// Request overhead for a specific HPKE KEM:
/// X25519 → 55 B, X-Wing (`0x647a`, `n_enc = 1,120`) → `1,143 B`.
pub fn request_overhead_for_kem(kem: Kem) -> usize {
    OHTTP_FIXED_REQUEST_OVERHEAD + kem.n_enc()
}

pub fn is_bucket(bucket: usize) -> bool {
    bucket == BUCKET_16K || bucket == BUCKET_32K
}

/// KEM preference order (X-Wing first — Blueprint v2.0 PQ-ready config; then X25519).
fn kem_rank(kem: Kem) -> u8 {
    match kem {
        Kem::XWing => 0,
        Kem::X25519Sha256 => 1,
        Kem::P256Sha256 => 2,
        Kem::P384Sha384 => 3,
        Kem::P521Sha512 => 4,
    }
}

/// Decode the advertised `application/ohttp-keys` list **once** and select the single
/// config used for sealing.
///
/// * `pinned_key_id == Some(id)`: only a config whose `key_id()` equals `id` is eligible;
///   if the list does not advertise it the request fails closed with `E-0510`.
/// * Among eligible configs the preferred KEM wins (X-Wing > X25519 > P-256 > P-384 > P-521),
///   matching the Blueprint v2.0 hybrid direction while staying wire-compatible with X25519.
/// * Returns `(config, request_overhead)` where the overhead is derived from the selected
///   KEM's `n_enc()`.
pub fn select_key_config(
    config_list: &[u8],
    pinned_key_id: Option<u8>,
) -> Result<(KeyConfig, usize), (&'static str, &'static str)> {
    let configs = KeyConfig::decode_list(config_list)
        .map_err(|_| ("E-0510", "OHTTP key config decode failed"))?;
    if configs.is_empty() {
        return Err(("E-0510", "empty OHTTP config list"));
    }
    if let Some(pin) = pinned_key_id {
        if !configs.iter().any(|c| c.key_id() == pin) {
            return Err(("E-0510", "OHTTP key_id pin mismatch"));
        }
    }
    let mut best: Option<&KeyConfig> = None;
    for cfg in &configs {
        if let Some(pin) = pinned_key_id {
            if cfg.key_id() != pin {
                continue;
            }
        }
        if cfg.symmetric().is_empty() {
            continue;
        }
        match best {
            None => best = Some(cfg),
            Some(cur) if kem_rank(cfg.kem()) < kem_rank(cur.kem()) => best = Some(cfg),
            _ => {}
        }
    }
    let chosen = best
        .ok_or(("E-0510", "no usable OHTTP key config"))?
        .clone();
    let overhead = request_overhead_for_kem(chosen.kem());
    Ok((chosen, overhead))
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

/// Response headers that are always stripped before returning to JS: cookies and any
/// client-IP echo / proxy forwarding header (`#537`).
pub fn is_stripped_response_header(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "set-cookie"
            | "set-cookie2"
            | "x-forwarded-for"
            | "forwarded"
            | "cf-connecting-ip"
            | "true-client-ip"
            | "x-real-ip"
    )
}

pub fn open_response_parts(client_response: ClientResponse, enc_response: &[u8]) -> OpenResult {
    let plaintext = client_response
        .decapsulate(enc_response)
        .map_err(|_| ("E-0202", "OHTTP response decapsulation failed"))?;
    let mut cursor = Cursor::new(plaintext.as_slice());
    let msg = BhttpMessage::read_bhttp(&mut cursor)
        .map_err(|_| ("E-0202", "binary HTTP response parse failed"))?;
    // Reject trailing garbage after the binary-HTTP message (previously silently ignored).
    if cursor.position() as usize != plaintext.len() {
        return Err(("E-0202", "trailing bytes after binary HTTP response"));
    }
    // A non-response frame (e.g. a binary-HTTP request or missing status) is a protocol
    // error — never converted into a synthetic HTTP 500.
    let status = msg
        .control()
        .status()
        .map(|s| s.code())
        .ok_or(("E-0202", "not a binary HTTP response"))?;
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
        .filter(|(k, _)| !is_stripped_response_header(k))
        .collect();
    Ok((status, headers, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bhttp::StatusCode;
    use ohttp::hpke::{Aead, Kdf};
    use ohttp::{ClientRequest, Server, SymmetricSuite};

    fn x25519_config(key_id: u8) -> (KeyConfig, Vec<u8>) {
        let suite = SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305);
        let cfg = KeyConfig::new(key_id, Kem::X25519Sha256, vec![suite]).unwrap();
        let list = KeyConfig::encode_list(&[&cfg]).unwrap();
        (cfg, list)
    }

    fn xwing_config(key_id: u8) -> (KeyConfig, Vec<u8>) {
        let suite = SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305);
        let cfg = KeyConfig::new(key_id, Kem::XWing, vec![suite]).unwrap();
        let list = KeyConfig::encode_list(&[&cfg]).unwrap();
        (cfg, list)
    }

    /// Build `(client_response, enc_request)` for a request sealed to `cfg`.
    fn client_exchange(cfg: &KeyConfig, plaintext: &[u8]) -> (ClientResponse, Vec<u8>) {
        let list = KeyConfig::encode_list(&[cfg]).unwrap();
        let (_, overhead) = select_key_config(&list, None).unwrap();
        let client = ClientRequest::from_encoded_config_list(&list).unwrap();
        let (enc_request, client_response) = client.encapsulate(plaintext).unwrap();
        // sanity: caller passes a plaintext of exact length; overhead is reported separately
        let _ = overhead;
        (client_response, enc_request)
    }

    fn response_plaintext(status: u16, headers: &[(&[u8], &[u8])], content: &[u8]) -> Vec<u8> {
        let mut msg = BhttpMessage::response(StatusCode::try_from(status).unwrap());
        for (k, v) in headers {
            msg.put_header(k.to_vec(), v.to_vec());
        }
        msg.write_content(content);
        let mut out = Vec::new();
        msg.write_bhttp(BhttpMode::KnownLength, &mut out).unwrap();
        out
    }

    #[test]
    fn ohttp_select_config_decodes_once_pins_key_id_and_prefers_xwing() {
        let (_c1, list1) = x25519_config(1);
        let (cfg, overhead) = select_key_config(&list1, None).unwrap();
        assert_eq!(cfg.key_id(), 1);
        assert_eq!(cfg.kem(), Kem::X25519Sha256);
        assert_eq!(overhead, 55);
        assert_eq!(overhead, OHTTP_REQUEST_OVERHEAD);

        // key_id pin mismatch fails closed.
        assert_eq!(
            select_key_config(&list1, Some(9)).unwrap_err().0,
            "E-0510"
        );
        assert_eq!(select_key_config(&list1, Some(1)).unwrap().0.key_id(), 1);

        // X-Wing config: dynamic overhead 7 + 1120 + 16 = 1143, preferred over X25519.
        let (_cx, listx) = xwing_config(2);
        let (cfgx, overheadx) = select_key_config(&listx, None).unwrap();
        assert_eq!(cfgx.kem(), Kem::XWing);
        assert_eq!(overheadx, 1_143);
        assert_eq!(request_overhead_for_kem(Kem::XWing), 1_143);

        // Mixed list with same key_id: X-Wing wins over X25519 (ordered advertisement).
        let (c_xw, _) = xwing_config(5);
        let (c_x25519, _) = x25519_config(5);
        let mixed = KeyConfig::encode_list(&[&c_x25519, &c_xw]).unwrap();
        let (chosen, ov) = select_key_config(&mixed, Some(5)).unwrap();
        assert_eq!(chosen.kem(), Kem::XWing);
        assert_eq!(ov, 1_143);

        // Empty list / garbage rejected.
        assert!(select_key_config(&[], None).is_err());
        assert!(select_key_config(&[0, 1, 2], None).is_err());
    }

    #[test]
    fn ohttp_response_rejects_trailing_bytes() {
        let (cfg, _list) = x25519_config(3);
        let server = Server::new(cfg.clone()).unwrap();
        let (client_response, enc_request) = client_exchange(&cfg, &[0u8; 64]);
        let (_req_pt, server_response) = server.decapsulate(&enc_request).unwrap();
        let mut pt = response_plaintext(200, &[(b"content-type", b"application/json")], b"{}");
        pt.push(0x00); // trailing garbage after the bHTTP message
        let enc_response = server_response.encapsulate(&pt).unwrap();
        assert_eq!(
            open_response_parts(client_response, &enc_response),
            Err(("E-0202", "trailing bytes after binary HTTP response"))
        );
    }

    #[test]
    fn ohttp_response_rejects_non_response_bhttp_frame() {
        let (cfg, _list) = x25519_config(4);
        let server = Server::new(cfg.clone()).unwrap();
        let (client_response, enc_request) = client_exchange(&cfg, &[0u8; 64]);
        let (_req_pt, server_response) = server.decapsulate(&enc_request).unwrap();
        // A bHTTP request frame (no status control data) sent in place of a response.
        let mut req = BhttpMessage::request(
            b"GET".to_vec(),
            b"https".to_vec(),
            b"gw".to_vec(),
            b"/x".to_vec(),
        );
        req.write_content(b"\x00\x00\x00\x00");
        let mut pt = Vec::new();
        req.write_bhttp(BhttpMode::KnownLength, &mut pt).unwrap();
        let enc_response = server_response.encapsulate(&pt).unwrap();
        assert_eq!(
            open_response_parts(client_response, &enc_response),
            Err(("E-0202", "not a binary HTTP response"))
        );
    }

    #[test]
    fn ohttp_response_strips_all_ip_and_cookie_headers() {
        let (cfg, _list) = x25519_config(5);
        let server = Server::new(cfg.clone()).unwrap();
        let (client_response, enc_request) = client_exchange(&cfg, &[0u8; 64]);
        let (_req_pt, server_response) = server.decapsulate(&enc_request).unwrap();
        let pt = response_plaintext(
            200,
            &[
                (b"content-type", b"application/json"),
                (b"set-cookie", b"a=b"),
                (b"set-cookie2", b"c=d"),
                (b"x-forwarded-for", b"1.2.3.4"),
                (b"forwarded", b"for=1.2.3.4"),
                (b"cf-connecting-ip", b"5.6.7.8"),
                (b"true-client-ip", b"9.9.9.9"),
                (b"x-real-ip", b"10.0.0.1"),
            ],
            b"\x02\x00\x00\x00{}",
        );
        let enc_response = server_response.encapsulate(&pt).unwrap();
        let (status, headers, body) = open_response_parts(client_response, &enc_response).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, b"{}");
        let names: Vec<&str> = headers.iter().map(|(k, _)| k.as_str()).collect();
        assert!(names.contains(&"content-type"));
        for banned in [
            "set-cookie",
            "set-cookie2",
            "x-forwarded-for",
            "forwarded",
            "cf-connecting-ip",
            "true-client-ip",
            "x-real-ip",
        ] {
            assert!(!names.contains(&banned), "header {banned} must be stripped");
        }
    }

    #[test]
    fn ohttp_xwing_seal_and_open_roundtrip() {
        let (cfg, list) = xwing_config(7);
        let server = Server::new(cfg.clone()).unwrap();
        let (_, overhead) = select_key_config(&list, Some(7)).unwrap();
        assert_eq!(overhead, 1_143);
        let pt_len = 16_384 - overhead;
        let pt = build_request_exact("GET", "gw", "/v1/tip", "", b"", pt_len).unwrap();
        assert_eq!(pt.len(), pt_len);
        let client = ClientRequest::from_encoded_config_list(&list).unwrap();
        let (enc_request, client_response) = client.encapsulate(&pt).unwrap();
        assert_eq!(enc_request.len(), 16_384);
        let (req_pt, server_response) = server.decapsulate(&enc_request).unwrap();
        assert_eq!(req_pt, pt);
        let resp_pt = response_plaintext(200, &[], b"\x02\x00\x00\x00{}");
        let enc_response = server_response.encapsulate(&resp_pt).unwrap();
        let (status, _headers, body) = open_response_parts(client_response, &enc_response).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, b"{}");
    }
}
