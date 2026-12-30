//! Strict `lec-uri` parser (Blueprint §3.7.2):
//! `lemonz:<zu|tu>?amount=<decimal>&memo=<base64url>&message=<percent>&req-<key>=<value>`
//!
//! Rules enforced:
//! * `amount`: ASCII digits + at most one `.`; at most 8 decimals; no `+`/`-`/`,`/exponent/space;
//!   `1.` and `.5` are non-canonical and rejected; value must be `> 0` and `<= u64::MAX` lem.
//! * `memo`: unpadded base64url, at most 1,024 raw bytes, canonical trailing bits; forbidden on `tu`.
//! * `message`: percent-encoded UTF-8, at most 256 bytes.
//! * `req-*`: unknown or unsupported required parameters reject the whole URI (`E-0105`).
//!   Any unknown parameter is rejected.
//! * Secrets (`view_key`, `spend_key`, `seed`, `tx_key`) are forbidden.
//! * Whole URI length `<= 4,096` bytes; parser is idempotent.

use crate::address::{Address, AddressError, UnifiedAddress};
use crate::constants::*;
use core::fmt;

/// URI parse error taxonomy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UriError {
    /// Address parse failure (E-0101/E-0102/E-0106).
    Address(AddressError),
    /// `memo` on a transparent `tu` address (`E-0103`).
    MemoOnTransparent,
    /// Invalid memo encoding or too large (`E-0104`).
    InvalidMemo(&'static str),
    /// Unknown or unexecutable `req-*`, unknown parameter, duplicate parameter, forbidden key
    /// (`E-0105`).
    UnknownParameter(String),
    /// Invalid amount (`E-0106`).
    InvalidAmount(&'static str),
    /// Invalid message (`E-0106`).
    InvalidMessage(&'static str),
    /// Malformed URI, scheme, percent-encoding or length (`E-0107`).
    Malformed(&'static str),
}

impl UriError {
    pub const fn code(&self) -> &'static str {
        match self {
            UriError::Address(e) => e.code(),
            UriError::MemoOnTransparent => "E-0103",
            UriError::InvalidMemo(_) => "E-0104",
            UriError::UnknownParameter(_) => "E-0105",
            UriError::InvalidAmount(_) => "E-0106",
            UriError::InvalidMessage(_) => "E-0106",
            UriError::Malformed(_) => "E-0107",
        }
    }
}

impl fmt::Display for UriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UriError::Address(e) => write!(f, "{e}"),
            UriError::MemoOnTransparent => write!(
                f,
                "E-0103: memo is not allowed on a transparent (tu) address"
            ),
            UriError::InvalidMemo(s) => write!(f, "E-0104: invalid memo: {s}"),
            UriError::UnknownParameter(s) => {
                write!(f, "E-0105: unknown/unexecutable parameter: {s}")
            }
            UriError::InvalidAmount(s) => write!(f, "E-0106: invalid amount: {s}"),
            UriError::InvalidMessage(s) => write!(f, "E-0106: invalid message: {s}"),
            UriError::Malformed(s) => write!(f, "E-0107: malformed URI: {s}"),
        }
    }
}

impl std::error::Error for UriError {}

/// Maximum URI byte length.
pub const MAX_URI_BYTES: usize = 4_096;
/// Maximum memo raw bytes in a URI.
pub const MAX_URI_MEMO_BYTES: usize = 1_024;
/// Maximum message bytes.
pub const MAX_URI_MESSAGE_BYTES: usize = 256;
/// URI scheme prefix.
pub const URI_SCHEME: &str = "lemonz:";

/// Supported `req-*` keys.
pub const REQ_MEMO_HASH: &str = "req-memo-hash";
pub const REQ_EXPIRY: &str = "req-expiry";

/// Parsed strict `lec-uri`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LecUri {
    pub address: Address,
    pub amount_lem: Option<u64>,
    pub memo: Option<Vec<u8>>,
    pub message: Option<String>,
    /// Supported required parameters in original order: `(key, value)` with key like `req-expiry`.
    pub required: Vec<(String, String)>,
}

fn parse_amount_lem(s: &str) -> Result<u64, UriError> {
    if s.is_empty() {
        return Err(UriError::InvalidAmount("empty"));
    }
    if !s.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err(UriError::InvalidAmount(
            "only ASCII digits and one dot allowed",
        ));
    }
    let mut dots = s.match_indices('.');
    let (int_part, frac_part) = match dots.next() {
        Some((i, _)) => {
            if dots.next().is_some() {
                return Err(UriError::InvalidAmount("multiple dots"));
            }
            (&s[..i], Some(&s[i + 1..]))
        }
        None => (s, None),
    };
    if int_part.is_empty() {
        return Err(UriError::InvalidAmount(".5 is non-canonical"));
    }
    if int_part.len() > 1 && int_part.starts_with('0') {
        return Err(UriError::InvalidAmount("leading zero"));
    }
    let whole: u64 = int_part
        .parse()
        .map_err(|_| UriError::InvalidAmount("integer overflow"))?;
    let frac_value: u64 = match frac_part {
        None => 0u64,
        Some(f) => {
            if f.is_empty() {
                return Err(UriError::InvalidAmount("trailing dot"));
            }
            if f.len() > 8 {
                return Err(UriError::InvalidAmount("more than 8 decimals"));
            }
            let v: u64 = f
                .parse()
                .map_err(|_| UriError::InvalidAmount("invalid fraction"))?;
            v * 10u64.pow(8 - f.len() as u32)
        }
    };
    let lem = whole
        .checked_mul(LEM_PER_LEC)
        .and_then(|v| v.checked_add(frac_value))
        .ok_or(UriError::InvalidAmount("u64 overflow"))?;
    if lem == 0 {
        return Err(UriError::InvalidAmount("amount must be > 0"));
    }
    Ok(lem)
}

/// Canonical minimal decimal representation of `lem` with at most 8 fractional digits.
/// Trailing fractional zeros are trimmed; integers have no decimal point.
pub fn format_amount_lem(lem: u64) -> String {
    let whole = lem / LEM_PER_LEC;
    let frac = lem % LEM_PER_LEC;
    if frac == 0 {
        return whole.to_string();
    }
    let frac8 = format!("{frac:08}");
    let trimmed = frac8.trim_end_matches('0');
    format!("{whole}.{trimmed}")
}

fn b64url_value(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn b64url_char(v: u8) -> u8 {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    A[v as usize]
}

fn base64url_decode_strict(s: &str) -> Result<Vec<u8>, UriError> {
    let bytes = s.as_bytes();
    if bytes.contains(&b'=') {
        return Err(UriError::InvalidMemo("padding '=' not allowed"));
    }
    if bytes.len() % 4 == 1 {
        return Err(UriError::InvalidMemo("invalid base64url length"));
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        let v = b64url_value(b).ok_or(UriError::InvalidMemo("invalid base64url character"))?;
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits > 0 && (acc & ((1 << bits) - 1)) != 0 {
        return Err(UriError::InvalidMemo("non-canonical trailing bits"));
    }
    Ok(out)
}

fn base64url_encode_unpadded(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(b64url_char(((n >> 18) & 63) as u8) as char);
        out.push(b64url_char(((n >> 12) & 63) as u8) as char);
        if chunk.len() >= 2 {
            out.push(b64url_char(((n >> 6) & 63) as u8) as char);
        }
        if chunk.len() == 3 {
            out.push(b64url_char((n & 63) as u8) as char);
        }
    }
    out
}

fn percent_decode(s: &str) -> Result<Vec<u8>, UriError> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                if i + 2 >= b.len() {
                    return Err(UriError::Malformed("truncated percent escape"));
                }
                let hi = (b[i + 1] as char).to_digit(16);
                let lo = (b[i + 2] as char).to_digit(16);
                let (hi, lo) = match (hi, lo) {
                    (Some(h), Some(l))
                        if b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() =>
                    {
                        (h, l)
                    }
                    _ => return Err(UriError::Malformed("invalid percent escape")),
                };
                out.push(((hi << 4) | lo) as u8);
                i += 3;
            }
            b'+' => return Err(UriError::Malformed("'+' is not a space in lec-uri")),
            b' ' => return Err(UriError::Malformed("space must be percent-encoded")),
            c if c >= 0x80 => return Err(UriError::Malformed("non-ASCII must be percent-encoded")),
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Ok(out)
}

fn percent_encode_non_unreserved(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len());
    for &b in data {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

fn validate_req_value(key: &str, value: &str) -> Result<(), UriError> {
    match key {
        REQ_MEMO_HASH => {
            if value.len() != 64
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(UriError::UnknownParameter(key.to_string()));
            }
            Ok(())
        }
        REQ_EXPIRY => {
            if value.is_empty()
                || !value.bytes().all(|b| b.is_ascii_digit())
                || value.starts_with('0')
                || value.parse::<u64>().is_err()
            {
                return Err(UriError::UnknownParameter(key.to_string()));
            }
            Ok(())
        }
        _ => Err(UriError::UnknownParameter(key.to_string())),
    }
}

impl LecUri {
    /// Parse a strict `lemonz:` URI for `network`.
    pub fn parse(s: &str, network: Network) -> Result<Self, UriError> {
        if s.len() > MAX_URI_BYTES {
            return Err(UriError::Malformed("URI longer than 4 KiB"));
        }
        if !s.is_ascii() {
            return Err(UriError::Malformed("non-ASCII URI"));
        }
        if s.bytes().any(|b| b.is_ascii_control()) {
            return Err(UriError::Malformed("control character"));
        }
        if s.contains('#') {
            return Err(UriError::Malformed("fragment not allowed"));
        }
        let rest = s
            .strip_prefix(URI_SCHEME)
            .ok_or(UriError::Malformed("scheme must be lemonz:"))?;
        // The address ends at the first '?'.
        let (addr_str, query) = match rest.split_once('?') {
            Some((a, q)) => (a, Some(q)),
            None => (rest, None),
        };
        if addr_str.is_empty() {
            return Err(UriError::Malformed("missing address"));
        }
        let address = Address::parse(addr_str, network).map_err(UriError::Address)?;

        let mut amount_lem = None;
        let mut memo: Option<Vec<u8>> = None;
        let mut message: Option<String> = None;
        let mut required: Vec<(String, String)> = Vec::new();
        if let Some(q) = query {
            if q.is_empty() {
                return Err(UriError::Malformed("empty query"));
            }
            for pair in q.split('&') {
                if pair.is_empty() {
                    return Err(UriError::Malformed("empty query parameter"));
                }
                let (key, value) = pair
                    .split_once('=')
                    .ok_or(UriError::Malformed("query parameter missing '='"))?;
                if key.is_empty() {
                    return Err(UriError::Malformed("empty parameter name"));
                }
                if !key
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
                {
                    return Err(UriError::Malformed("invalid parameter name"));
                }
                match key {
                    "amount" => {
                        if amount_lem.is_some() {
                            return Err(UriError::UnknownParameter("duplicate amount".into()));
                        }
                        amount_lem = Some(parse_amount_lem(value)?);
                    }
                    "memo" => {
                        if memo.is_some() {
                            return Err(UriError::UnknownParameter("duplicate memo".into()));
                        }
                        if address.is_transparent() {
                            return Err(UriError::MemoOnTransparent);
                        }
                        let decoded = base64url_decode_strict(value)?;
                        if decoded.len() > MAX_URI_MEMO_BYTES {
                            return Err(UriError::InvalidMemo("memo larger than 1,024 bytes"));
                        }
                        memo = Some(decoded);
                    }
                    "message" => {
                        if message.is_some() {
                            return Err(UriError::UnknownParameter("duplicate message".into()));
                        }
                        let decoded = percent_decode(value)?;
                        if decoded.len() > MAX_URI_MESSAGE_BYTES {
                            return Err(UriError::InvalidMessage("message larger than 256 bytes"));
                        }
                        if decoded.iter().any(|&b| b < 0x20 || b == 0x7f) {
                            return Err(UriError::InvalidMessage("control character"));
                        }
                        let text = String::from_utf8(decoded)
                            .map_err(|_| UriError::InvalidMessage("invalid UTF-8"))?;
                        message = Some(text);
                    }
                    k if k.starts_with("req-") => {
                        if required.iter().any(|(ek, _)| ek == k) {
                            return Err(UriError::UnknownParameter(format!("duplicate {k}")));
                        }
                        validate_req_value(k, value)?;
                        required.push((k.to_string(), value.to_string()));
                    }
                    "view_key" | "spend_key" | "seed" | "tx_key" => {
                        return Err(UriError::UnknownParameter(key.to_string()));
                    }
                    _ => return Err(UriError::UnknownParameter(key.to_string())),
                }
            }
        }
        let uri = LecUri {
            address,
            amount_lem,
            memo,
            message,
            required,
        };
        // Sanity: memo only on unified addresses (also checked above when parsing).
        if uri.memo.is_some() && uri.address.is_transparent() {
            return Err(UriError::MemoOnTransparent);
        }
        Ok(uri)
    }

    /// Canonical encode back to a `lemonz:` URI string.
    pub fn to_uri(&self) -> Result<String, UriError> {
        let mut s = String::new();
        s.push_str(URI_SCHEME);
        // Re-encode address with the HRP already embedded; derive network from HRP prefix.
        let addr = self.address.encode_from_payload_hrp()?;
        s.push_str(&addr);
        let mut params: Vec<String> = Vec::new();
        if let Some(amt) = self.amount_lem {
            params.push(format!("amount={}", format_amount_lem(amt)));
        }
        if let Some(m) = &self.memo {
            if self.address.is_transparent() {
                return Err(UriError::MemoOnTransparent);
            }
            if m.len() > MAX_URI_MEMO_BYTES {
                return Err(UriError::InvalidMemo("memo larger than 1,024 bytes"));
            }
            params.push(format!("memo={}", base64url_encode_unpadded(m)));
        }
        if let Some(msg) = &self.message {
            params.push(format!(
                "message={}",
                percent_encode_non_unreserved(msg.as_bytes())
            ));
        }
        for (k, v) in &self.required {
            validate_req_value(k, v)?;
            params.push(format!("{k}={v}"));
        }
        if !params.is_empty() {
            s.push('?');
            s.push_str(&params.join("&"));
        }
        if s.len() > MAX_URI_BYTES {
            return Err(UriError::Malformed("URI longer than 4 KiB"));
        }
        Ok(s)
    }
}

impl Address {
    /// Encode using the HRP implied by the embedded network id.
    fn encode_from_payload_hrp(&self) -> Result<String, UriError> {
        let network = match self {
            Address::Unified(UnifiedAddress { network_id, .. })
            | Address::Transparent(crate::address::TransparentAddress { network_id, .. }) => {
                match *network_id {
                    0x4C => Network::Mainnet,
                    0x54 => Network::Testnet,
                    0x44 => Network::Devnet,
                    0x52 => Network::Regtest,
                    _ => return Err(UriError::Malformed("unknown network id")),
                }
            }
        };
        self.encode(network).map_err(UriError::Address)
    }
}
