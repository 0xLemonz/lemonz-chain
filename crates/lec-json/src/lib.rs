#![forbid(unsafe_code)]
//! Minimal dependency-free strict JSON (RFC 8259 subset: integers only, no floats).
//! Used for the loopback JSON-RPC server and the desktop miner; no network/serde
//! dependency, cross-compiles trivially to Windows GNU/MSVC and Linux.

use std::fmt;

/// JSON value.
#[derive(Clone, Debug)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl PartialEq for JsonValue {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (JsonValue::Null, JsonValue::Null) => true,
            (JsonValue::Bool(a), JsonValue::Bool(b)) => a == b,
            (JsonValue::Int(a), JsonValue::Int(b)) => a == b,
            (JsonValue::Str(a), JsonValue::Str(b)) => a == b,
            (JsonValue::Array(a), JsonValue::Array(b)) => a == b,
            (JsonValue::Object(a), JsonValue::Object(b)) => {
                if a.len() != b.len() {
                    return false;
                }
                let mut ai: Vec<&(String, JsonValue)> = a.iter().collect();
                let mut bi: Vec<&(String, JsonValue)> = b.iter().collect();
                ai.sort_by(|x, y| x.0.cmp(&y.0));
                bi.sort_by(|x, y| x.0.cmp(&y.0));
                ai.iter()
                    .zip(bi.iter())
                    .all(|(x, y)| x.0 == y.0 && x.1 == y.1)
            }
            _ => false,
        }
    }
}

impl Eq for JsonValue {}

impl JsonValue {
    /// Object field lookup (first match).
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(v) => v.iter().find(|(k, _)| k == key).map(|(_, val)| val),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_i128(&self) -> Option<i128> {
        match self {
            JsonValue::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        let n = self.as_i128()?;
        u64::try_from(n).ok()
    }

    pub fn as_u32(&self) -> Option<u32> {
        let n = self.as_i128()?;
        u32::try_from(n).ok()
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            JsonValue::Object(o) => Some(o),
            _ => None,
        }
    }

    /// Serialize with object keys sorted (canonical for our responses/tests).
    pub fn encode(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        match self {
            JsonValue::Null => out.push_str("null"),
            JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            JsonValue::Int(n) => out.push_str(&n.to_string()),
            JsonValue::Str(s) => write_json_string(s, out),
            JsonValue::Array(a) => {
                out.push('[');
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write(out);
                }
                out.push(']');
            }
            JsonValue::Object(o) => {
                let mut entries: Vec<&(String, JsonValue)> = o.iter().collect();
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                out.push('{');
                for (i, (k, v)) in entries.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_string(k, out);
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Hard parser limits (J-1: bounded recursion / memory for untrusted JSON).
pub const MAX_JSON_DEPTH: usize = 64;
/// Maximum accepted input size in bytes (256 KiB; Worker Free API bodies).
pub const MAX_JSON_BYTES: usize = 256 * 1024;
/// Maximum array elements in one array.
pub const MAX_ARRAY_LEN: usize = 4_096;
/// Maximum object members in one object.
pub const MAX_OBJECT_KEYS: usize = 1_024;

/// Machine-readable parse error category.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsonErrorKind {
    /// Malformed JSON syntax.
    Syntax,
    /// Nesting depth exceeded `MAX_JSON_DEPTH`.
    DepthExceeded,
    /// Input exceeds `MAX_JSON_BYTES`.
    TooLarge,
    /// Array/object member limit exceeded.
    LimitExceeded,
}

/// JSON parse error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonError {
    pub kind: JsonErrorKind,
    pub message: String,
    pub offset: usize,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JSON error at offset {}: {}", self.offset, self.message)
    }
}

impl std::error::Error for JsonError {}

fn err<T>(message: impl Into<String>, offset: usize) -> Result<T, JsonError> {
    err_kind(JsonErrorKind::Syntax, message, offset)
}

fn err_kind<T>(kind: JsonErrorKind, message: impl Into<String>, offset: usize) -> Result<T, JsonError> {
    Err(JsonError {
        kind,
        message: message.into(),
        offset,
    })
}

/// Strict JSON parser: trailing bytes, floats, duplicate object keys, and non-canonical
/// escapes are rejected.
pub fn parse(input: &str) -> Result<JsonValue, JsonError> {
    if input.len() > MAX_JSON_BYTES {
        return err_kind(
            JsonErrorKind::TooLarge,
            format!("JSON input {} bytes exceeds MAX_JSON_BYTES={MAX_JSON_BYTES}", input.len()),
            0,
        );
    }
    let mut p = Parser {
        b: input.as_bytes(),
        i: 0,
        depth: 0,
    };
    p.skip_ws();
    let v = p.value()?;
    p.skip_ws();
    if p.i != p.b.len() {
        return err("trailing bytes after JSON value", p.i);
    }
    Ok(v)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\r' | b'\n') {
            self.i += 1;
        }
    }

    fn value(&mut self) -> Result<JsonValue, JsonError> {
        self.skip_ws();
        let Some(&c) = self.b.get(self.i) else {
            return err("unexpected end of input", self.i);
        };
        match c {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => Ok(JsonValue::Str(self.string()?)),
            b't' => self.literal(b"true", JsonValue::Bool(true)),
            b'f' => self.literal(b"false", JsonValue::Bool(false)),
            b'n' => self.literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.int(),
            _ => err("unexpected character", self.i),
        }
    }

    fn literal(&mut self, lit: &[u8], v: JsonValue) -> Result<JsonValue, JsonError> {
        if self.b[self.i..].starts_with(lit) {
            self.i += lit.len();
            Ok(v)
        } else {
            err("invalid literal", self.i)
        }
    }

    fn int(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.i;
        if self.b[self.i] == b'-' {
            self.i += 1;
        }
        if self.i >= self.b.len() || !self.b[self.i].is_ascii_digit() {
            return err("invalid number", start);
        }
        if self.b[self.i] == b'0' {
            self.i += 1;
            if self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                return err("leading zero in number", start);
            }
        } else {
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
        }
        if self.i < self.b.len() && matches!(self.b[self.i], b'.' | b'e' | b'E') {
            return err("floats are not supported", self.i);
        }
        let s = std::str::from_utf8(&self.b[start..self.i]).map_err(|_| JsonError {
            kind: JsonErrorKind::Syntax,
            message: "invalid number utf8".into(),
            offset: start,
        })?;
        let n: i128 = s.parse().map_err(|_| JsonError {
            kind: JsonErrorKind::Syntax,
            message: "integer out of range".into(),
            offset: start,
        })?;
        Ok(JsonValue::Int(n))
    }

    fn string(&mut self) -> Result<String, JsonError> {
        // Assumes current byte is '"'.
        self.i += 1;
        let mut out = String::new();
        // Fast ASCII run buffer: flat strings (the common case) are scanned once, O(n).
        let mut run_start = self.i;
        while self.i < self.b.len() {
            let c = self.b[self.i];
            if c == b'"' {
                if self.i > run_start {
                    let run = std::str::from_utf8(&self.b[run_start..self.i])
                        .map_err(|_| JsonError {
                            kind: JsonErrorKind::Syntax,
                            message: "invalid utf8 in string".into(),
                            offset: run_start,
                        })?;
                    out.push_str(run);
                }
                self.i += 1;
                return Ok(out);
            }
            if c == b'\\' {
                if self.i > run_start {
                    let run = std::str::from_utf8(&self.b[run_start..self.i])
                        .map_err(|_| JsonError {
                            kind: JsonErrorKind::Syntax,
                            message: "invalid utf8 in string".into(),
                            offset: run_start,
                        })?;
                    out.push_str(run);
                }
                self.i += 1;
                let Some(&e) = self.b.get(self.i) else {
                    return err("unterminated escape", self.i);
                };
                self.i += 1;
                match e {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.hex4()?;
                        let ch = if (0xD800..=0xDBFF).contains(&code) {
                            // High surrogate: must be followed by an escaped low surrogate.
                            if self.i + 2 > self.b.len()
                                || self.b[self.i] != b'\\'
                                || self.b[self.i + 1] != b'u'
                            {
                                return err("lone high surrogate", self.i);
                            }
                            self.i += 2;
                            let low = self.hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return err("invalid low surrogate", self.i);
                            }
                            let scalar = 0x10000u32
                                + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            char::from_u32(scalar).ok_or_else(|| JsonError {
                                kind: JsonErrorKind::Syntax,
                                message: "invalid unicode scalar".into(),
                                offset: self.i,
                            })?
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return err("lone low surrogate", self.i);
                        } else {
                            char::from_u32(code as u32).ok_or_else(|| JsonError {
                                kind: JsonErrorKind::Syntax,
                                message: "invalid unicode scalar".into(),
                                offset: self.i,
                            })?
                        };
                        out.push(ch);
                    }
                    _ => return err("invalid escape", self.i - 1),
                }
                run_start = self.i;
            } else if c < 0x20 {
                return err("unescaped control character", self.i);
            } else if c < 0x80 {
                self.i += 1;
            } else {
                // Decode exactly one UTF-8 scalar from its leading byte (constant work, no
                // re-validation of the entire remaining slice).
                let len = utf8_char_len(c).ok_or_else(|| JsonError {
                    kind: JsonErrorKind::Syntax,
                    message: "invalid utf8 lead byte".into(),
                    offset: self.i,
                })?;
                if self.i + len > self.b.len()
                    || std::str::from_utf8(&self.b[self.i..self.i + len]).is_err()
                {
                    return err("invalid utf8 in string", self.i);
                }
                self.i += len;
            }
        }
        err("unterminated string", self.i)
    }

    /// Parse exactly four hex digits of a \uXXXX escape (cursor after the `u`).
    fn hex4(&mut self) -> Result<u16, JsonError> {
        if self.i + 4 > self.b.len() {
            return err("truncated \\u escape", self.i);
        }
        let mut v = 0u16;
        for k in 0..4 {
            let b = self.b[self.i + k];
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => {
                    return err("bad \\u hex", self.i);
                }
            };
            v = (v << 4) | d;
        }
        self.i += 4;
        Ok(v)
    }

    fn array(&mut self) -> Result<JsonValue, JsonError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return err_kind(
                JsonErrorKind::DepthExceeded,
                format!("JSON nesting depth exceeds MAX_JSON_DEPTH={MAX_JSON_DEPTH}"),
                self.i,
            );
        }
        self.i += 1;
        let mut out = Vec::new();
        self.skip_ws();
        if self.i < self.b.len() && self.b[self.i] == b']' {
            self.i += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(out));
        }
        loop {
            if out.len() >= MAX_ARRAY_LEN {
                return err_kind(
                    JsonErrorKind::LimitExceeded,
                    format!("JSON array exceeds MAX_ARRAY_LEN={MAX_ARRAY_LEN}"),
                    self.i,
                );
            }
            out.push(self.value()?);
            self.skip_ws();
            let Some(&c) = self.b.get(self.i) else {
                return err("unterminated array", self.i);
            };
            if c == b',' {
                self.i += 1;
            } else if c == b']' {
                self.i += 1;
                self.depth -= 1;
                return Ok(JsonValue::Array(out));
            } else {
                return err("expected , or ]", self.i);
            }
        }
    }

    fn object(&mut self) -> Result<JsonValue, JsonError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return err_kind(
                JsonErrorKind::DepthExceeded,
                format!("JSON nesting depth exceeds MAX_JSON_DEPTH={MAX_JSON_DEPTH}"),
                self.i,
            );
        }
        self.i += 1;
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        self.skip_ws();
        if self.i < self.b.len() && self.b[self.i] == b'}' {
            self.i += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(out));
        }
        loop {
            if out.len() >= MAX_OBJECT_KEYS {
                return err_kind(
                    JsonErrorKind::LimitExceeded,
                    format!("JSON object exceeds MAX_OBJECT_KEYS={MAX_OBJECT_KEYS}"),
                    self.i,
                );
            }
            self.skip_ws();
            if self.i >= self.b.len() || self.b[self.i] != b'"' {
                return err("expected object key string", self.i);
            }
            let key = self.string()?;
            if !seen.insert(key.clone()) {
                return err("duplicate object key", self.i);
            }
            self.skip_ws();
            if self.i >= self.b.len() || self.b[self.i] != b':' {
                return err("expected : after key", self.i);
            }
            self.i += 1;
            let val = self.value()?;
            out.push((key, val));
            self.skip_ws();
            let Some(&c) = self.b.get(self.i) else {
                return err("unterminated object", self.i);
            };
            if c == b',' {
                self.i += 1;
            } else if c == b'}' {
                self.i += 1;
                self.depth -= 1;
                return Ok(JsonValue::Object(out));
            } else {
                return err("expected , or }", self.i);
            }
        }
    }
}

/// Length of a UTF-8 scalar from its leading byte.
fn utf8_char_len(b: u8) -> Option<usize> {
    if b < 0x80 {
        Some(1)
    } else if b >> 5 == 0b110 {
        Some(2)
    } else if b >> 4 == 0b1110 {
        Some(3)
    } else if b >> 3 == 0b11110 {
        Some(4)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_encode_roundtrip() {
        let v = parse(r#"{"b":[1,2,true,null,"x\n"],"a":{"k":-7}}"#).unwrap();
        assert_eq!(v.get("a").unwrap().get("k").unwrap().as_i128(), Some(-7));
        assert_eq!(v.encode(), r#"{"a":{"k":-7},"b":[1,2,true,null,"x\n"]}"#);
        assert_eq!(parse(&v.encode()).unwrap(), v);
    }

    #[test]
    fn rejects_trailing_duplicates_floats() {
        assert!(parse("{} x").is_err());
        assert!(parse(r#"{"a":1,"a":2}"#).is_err());
        assert!(parse("1.5").is_err());
        assert!(parse("01").is_err());
    }

    #[test]
    fn unicode_escape() {
        let v = parse(r#""\u0041""#).unwrap();
        assert_eq!(v.as_str(), Some("A"));
        let v2 = parse(r#""سلام""#).unwrap();
        assert_eq!(v2.as_str(), Some("سلام"));
        assert_eq!(parse(&v2.encode()).unwrap(), v2);
    }

    #[test]
    fn test_json_deep_nesting_returns_err_no_stack_overflow() {
        // J-1: depth 40,000 used to abort the process with a stack overflow (exit 134).
        let deep = format!("{}{}", "[".repeat(40_000), "]".repeat(40_000));
        let e = parse(&deep).unwrap_err();
        assert_eq!(e.kind, JsonErrorKind::DepthExceeded);
        // Depth 512 also rejected cleanly (Suçuk contract).
        let d512 = format!("{}{}", "[".repeat(512), "]".repeat(512));
        assert_eq!(parse(&d512).unwrap_err().kind, JsonErrorKind::DepthExceeded);
        // Exactly MAX_JSON_DEPTH nested arrays are accepted; one more is rejected.
        let ok_depth = format!(
            "{}1{}",
            "[".repeat(MAX_JSON_DEPTH),
            "]".repeat(MAX_JSON_DEPTH)
        );
        assert!(parse(&ok_depth).is_ok());
        let bad_depth = format!(
            "{}1{}",
            "[".repeat(MAX_JSON_DEPTH + 1),
            "]".repeat(MAX_JSON_DEPTH + 1)
        );
        assert_eq!(parse(&bad_depth).unwrap_err().kind, JsonErrorKind::DepthExceeded);
        // Deeply nested objects too.
        let deep_obj = format!("{}{}", "{\"a\":".repeat(2_000), "1".to_string() + &"}".repeat(2_000));
        assert_eq!(parse(&deep_obj).unwrap_err().kind, JsonErrorKind::DepthExceeded);
    }

    #[test]
    fn test_json_large_flat_string_linear_time() {
        // J-1: parsing a flat string used to be O(n^2) (from_utf8 over the remaining slice
        // on every scalar). 256 KiB must parse in well under 50 ms and scaling n→4n must not
        // blow up ~16x.
        let make = |n: usize| format!("\"{}\"", "a".repeat(n));
        let small = make(32_000);
        let large = make(128_000);
        let t0 = std::time::Instant::now();
        let _ = parse(&small).unwrap();
        let t_small = t0.elapsed();
        let t1 = std::time::Instant::now();
        let _ = parse(&large).unwrap();
        let t_large = t1.elapsed();
        assert!(
            t_large < std::time::Duration::from_millis(50),
            "128 KB flat string parse took {:?}",
            t_large
        );
        // Allow generous noise: quadratic would be ~16x; linear ~4x.
        assert!(
            t_large.as_nanos() <= t_small.as_nanos().saturating_mul(10) + 2_000_000,
            "non-linear scaling: 32KB={:?} 128KB={:?}",
            t_small,
            t_large
        );
        // 256 KiB max size accepted; one byte more rejected without parsing.
        let max_ok = format!("\"{}\"", "a".repeat(MAX_JSON_BYTES - 2));
        assert!(parse(&max_ok).is_ok());
        let too_big = format!("\"{}\"", "a".repeat(MAX_JSON_BYTES - 1));
        assert_eq!(parse(&too_big).unwrap_err().kind, JsonErrorKind::TooLarge);
        // Multibyte UTF-8 strings also parse linearly and correctly.
        let utf8 = format!("\"{}\"", "سلام".repeat(10_000));
        let v = parse(&utf8).unwrap();
        assert_eq!(v.as_str().unwrap().chars().count(), 40_000);
    }

    #[test]
    fn test_json_duplicate_key_rejected_and_surrogates() {
        assert!(parse(r#"{"a":1,"a":2}"#).is_err());
        // Surrogate pair escape decodes to the proper scalar; lone surrogates rejected.
        let v = parse(r#""\ud83d\ude00""#).unwrap();
        assert_eq!(v.as_str(), Some("😀"));
        assert!(parse(r#""\ud83d""#).is_err());
        assert!(parse(r#""\ude00""#).is_err());
        assert!(parse(r#""\ud83dx""#).is_err());
        assert!(parse(r#""\u12""#).is_err());
        // Limits: > MAX_ARRAY_LEN elements rejected.
        let big_arr = format!("[{}]", vec!["1"; MAX_ARRAY_LEN + 1].join(","));
        assert_eq!(
            parse(&big_arr).unwrap_err().kind,
            JsonErrorKind::LimitExceeded
        );
        let ok_arr = format!("[{}]", vec!["1"; MAX_ARRAY_LEN].join(","));
        assert!(parse(&ok_arr).is_ok());
    }

    /// Wave 2 fuzz: random byte soup, mutations of a valid document and adversarial
    /// escapes/nesting must never panic, and any accepted document must re-encode to a
    /// value that re-parses identically.
    #[test]
    fn test_json_fuzz_random_and_mutated_inputs_never_panic() {
        let mut x: u64 = 0x1234_5678_9ABC_DEF0;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let alphabet: &[u8] = b"{}[]\",:0123456789.eE+-truefalsn\\u048\n\t \x7f\xff";
        // 1) Random structured-ish byte soup (lossy UTF-8) — parse must never panic.
        for round in 0..3_000 {
            let len = (next() % 96) as usize;
            let mut raw = Vec::with_capacity(len);
            for _ in 0..len {
                raw.push(alphabet[(next() as usize) % alphabet.len()]);
            }
            let s = String::from_utf8_lossy(&raw);
            if let Ok(v) = parse(&s) {
                let enc = v.encode();
                assert_eq!(parse(&enc).unwrap(), v, "roundtrip round={round}");
            }
        }
        // 2) Mutations of a valid seed document.
        let seed = r#"{"a":[1,2,true,null,"x\n",{"k":-7}],"b":{},"c":"\u0041"}"#;
        let seed_bytes = seed.as_bytes();
        for _ in 0..2_000 {
            let mut m = seed_bytes.to_vec();
            let flips = 1 + (next() % 4) as usize;
            for _ in 0..flips {
                let pos = (next() as usize) % m.len();
                m[pos] = alphabet[(next() as usize) % alphabet.len()];
            }
            let s = String::from_utf8_lossy(&m);
            if let Ok(v) = parse(&s) {
                assert_eq!(parse(&v.encode()).unwrap(), v);
            }
        }
        // 3) Adversarial nesting and truncated escapes never abort.
        for _ in 0..200 {
            let n = (next() % 300) as usize;
            let s = format!("{}{}", "[".repeat(n), "}".repeat(n));
            let _ = parse(&s);
            let s2 = format!("\"{}\"", "\\u".repeat((next() % 100) as usize));
            let _ = parse(&s2);
            let s3 = format!("\"{}\"", "\\ud83d".repeat((next() % 20) as usize));
            let _ = parse(&s3);
        }
    }
}
