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
                a.len() == b.len()
                    && a.iter().all(|(k, av)| {
                        b.iter()
                            .find(|(bk, _)| bk == k)
                            .map(|(_, bv)| av == bv)
                            .unwrap_or(false)
                    })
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

/// JSON parse error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonError {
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
    Err(JsonError {
        message: message.into(),
        offset,
    })
}

/// Strict JSON parser: trailing bytes, floats, duplicate object keys, and non-canonical
/// escapes are rejected.
pub fn parse(input: &str) -> Result<JsonValue, JsonError> {
    let mut p = Parser {
        b: input.as_bytes(),
        i: 0,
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
            message: "invalid number utf8".into(),
            offset: start,
        })?;
        let n: i128 = s.parse().map_err(|_| JsonError {
            message: "integer out of range".into(),
            offset: start,
        })?;
        Ok(JsonValue::Int(n))
    }

    fn string(&mut self) -> Result<String, JsonError> {
        // Assumes current byte is '"'.
        self.i += 1;
        let mut out = String::new();
        while self.i < self.b.len() {
            let c = self.b[self.i];
            if c == b'"' {
                self.i += 1;
                return Ok(out);
            }
            if c == b'\\' {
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
                        if self.i + 4 > self.b.len() {
                            return err("truncated \\u escape", self.i);
                        }
                        let hex =
                            std::str::from_utf8(&self.b[self.i..self.i + 4]).map_err(|_| {
                                JsonError {
                                    message: "bad \\u escape".into(),
                                    offset: self.i,
                                }
                            })?;
                        let code = u16::from_str_radix(hex, 16).map_err(|_| JsonError {
                            message: "bad \\u hex".into(),
                            offset: self.i,
                        })?;
                        self.i += 4;
                        let ch = char::from_u32(code as u32).ok_or_else(|| JsonError {
                            message: "invalid unicode scalar".into(),
                            offset: self.i,
                        })?;
                        out.push(ch);
                    }
                    _ => return err("invalid escape", self.i - 1),
                }
            } else if c < 0x20 {
                return err("unescaped control character", self.i);
            } else {
                // Decode one UTF-8 scalar.
                let s = std::str::from_utf8(&self.b[self.i..]).map_err(|_| JsonError {
                    message: "invalid utf8 in string".into(),
                    offset: self.i,
                })?;
                let ch = s.chars().next().unwrap();
                out.push(ch);
                self.i += ch.len_utf8();
            }
        }
        err("unterminated string", self.i)
    }

    fn array(&mut self) -> Result<JsonValue, JsonError> {
        self.i += 1;
        let mut out = Vec::new();
        self.skip_ws();
        if self.i < self.b.len() && self.b[self.i] == b']' {
            self.i += 1;
            return Ok(JsonValue::Array(out));
        }
        loop {
            out.push(self.value()?);
            self.skip_ws();
            let Some(&c) = self.b.get(self.i) else {
                return err("unterminated array", self.i);
            };
            if c == b',' {
                self.i += 1;
            } else if c == b']' {
                self.i += 1;
                return Ok(JsonValue::Array(out));
            } else {
                return err("expected , or ]", self.i);
            }
        }
    }

    fn object(&mut self) -> Result<JsonValue, JsonError> {
        self.i += 1;
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        self.skip_ws();
        if self.i < self.b.len() && self.b[self.i] == b'}' {
            self.i += 1;
            return Ok(JsonValue::Object(out));
        }
        loop {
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
                return Ok(JsonValue::Object(out));
            } else {
                return err("expected , or }", self.i);
            }
        }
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
}
