//! `SupportDataGenerator` — scrubbed support report (Blueprint §8.1, design report §6.7).
//!
//! Allowed fields only: time, app version, OS version, device model, locale, free disk
//! space, Tor enabled/disabled, permission states, stable error code and a **scrubbed**
//! human message. **Never** seeds, keys, addresses, amounts, txids, nullifiers or memos
//! — [`scrub`] replaces any such token with `[REDACTED…]` and treats everything
//! after a sensitive key label as secret.

use core::fmt;

/// Allowed environment metadata collected locally (never contains secrets).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupportEnvironment {
    pub app_version: String,
    pub os_version: String,
    pub device_model: String,
    pub locale: String,
    pub free_disk_bytes: u64,
    pub tor_enabled: bool,
    pub permissions: Vec<String>,
}

impl Default for SupportEnvironment {
    fn default() -> Self {
        SupportEnvironment {
            app_version: "0.1.0".into(),
            os_version: String::new(),
            device_model: String::new(),
            locale: "fa-IR".into(),
            free_disk_bytes: 0,
            tor_enabled: false,
            permissions: Vec::new(),
        }
    }
}

/// Scrubbed support report ready to preview/copy by the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupportReport {
    pub generated_at: u64,
    pub app_version: String,
    pub os_version: String,
    pub device_model: String,
    pub locale: String,
    pub free_disk_bytes: u64,
    pub tor_enabled: bool,
    pub permissions: Vec<String>,
    pub error_code: Option<String>,
    pub message: String,
}

impl fmt::Display for SupportReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "time: {}", self.generated_at)?;
        writeln!(f, "app_version: {}", self.app_version)?;
        writeln!(f, "os_version: {}", self.os_version)?;
        writeln!(f, "device_model: {}", self.device_model)?;
        writeln!(f, "locale: {}", self.locale)?;
        writeln!(f, "free_disk_bytes: {}", self.free_disk_bytes)?;
        writeln!(f, "tor_enabled: {}", self.tor_enabled)?;
        writeln!(f, "permissions: {}", self.permissions.join(","))?;
        if let Some(code) = &self.error_code {
            writeln!(f, "error_code: {code}")?;
        }
        writeln!(f, "message: {}", self.message)?;
        Ok(())
    }
}

/// Sensitive key labels whose values are always redacted.
const SENSITIVE_LABELS: &[&str] = &[
    "seed",
    "mnemonic",
    "recovery phrase",
    "recovery_phrase",
    "private key",
    "private_key",
    "spend key",
    "spend_key",
    "view key",
    "view_key",
    "viewkey",
    "ivk",
    "ovk",
    "fvk",
    "ask",
    "qsk",
    "rseed",
    "rho",
    "nullifier",
    "memo",
    "txid",
    "wtxid",
    "address",
    "amount",
    "password",
    "prf",
];

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_blob_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
}

fn looks_like_bech32_addr(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    let hi = lower.find('1');
    let Some(sep) = hi else { return false };
    let hrp = &lower[..sep];
    let plausible_hrp = matches!(
        hrp,
        "zu" | "zut" | "zud" | "zur" | "tu" | "tut" | "tud" | "tur"
    );
    plausible_hrp && lower.len() > sep + 10
}

fn scrub_token(token: &str) -> String {
    if token.is_empty() {
        return String::new();
    }
    // Addresses (zu…/tu…) — including 2.3 KB unified addresses.
    if looks_like_bech32_addr(token) {
        return "[REDACTED-ADDR]".to_string();
    }
    // Hex hashes / keys (txid 64 hex, keys 64/128 hex, etc.).
    if token.len() >= 32 && is_hex(token) {
        if token.len() >= 96 {
            return "[REDACTED-KEY]".to_string();
        }
        return "[REDACTED-HASH]".to_string();
    }
    // Long base64url/opaque blobs (ciphertexts, recoveries, PRF outputs).
    if token.len() >= 32 && token.bytes().all(is_blob_char) {
        return "[REDACTED-BLOB]".to_string();
    }
    // Decimal amounts like 1.25 / 1,250 / 500000000 lem.
    let numeric = token
        .chars()
        .all(|c| c.is_ascii_digit() || c == '.' || c == ',');
    if numeric && token.chars().any(|c| c.is_ascii_digit()) && token.len() >= 3 {
        return "[REDACTED-NUMBER]".to_string();
    }
    token.to_string()
}

fn scrub_tokens(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut cur = String::new();
    let flush = |cur: &mut String, out: &mut String| {
        if !cur.is_empty() {
            out.push_str(&scrub_token(cur));
            cur.clear();
        }
    };
    for ch in line.chars() {
        if ch.is_whitespace() {
            flush(&mut cur, &mut out);
            out.push(ch);
        } else {
            cur.push(ch);
        }
    }
    flush(&mut cur, &mut out);
    out
}

fn scrub_line(line: &str) -> String {
    // First scrub every token (addresses / hashes / keys / blobs / numbers).
    let token_scrubbed = scrub_tokens(line);
    // If the line has a sensitive label, redact everything after the first ':' or '='.
    let lower = line.to_ascii_lowercase();
    for label in SENSITIVE_LABELS {
        if lower.contains(label) {
            if let Some(pos) = token_scrubbed
                .find(':')
                .into_iter()
                .chain(token_scrubbed.find('='))
                .min()
            {
                let head = &token_scrubbed[..=pos];
                return format!("{head} [REDACTED]");
            }
        }
    }
    token_scrubbed
}

/// Scrub free-form text so it is safe to put in a support report.
pub fn scrub(text: &str) -> String {
    text.lines().map(scrub_line).collect::<Vec<_>>().join("\n")
}

/// Generator producing scrubbed support data.
pub struct SupportDataGenerator;

impl SupportDataGenerator {
    /// Build a scrubbed report from the whitelisted environment + error code/message.
    pub fn generate(
        env: &SupportEnvironment,
        generated_at: u64,
        error_code: Option<&str>,
        message: &str,
    ) -> SupportReport {
        SupportReport {
            generated_at,
            app_version: env.app_version.clone(),
            os_version: scrub(&env.os_version),
            device_model: scrub(&env.device_model),
            locale: env.locale.clone(),
            free_disk_bytes: env.free_disk_bytes,
            tor_enabled: env.tor_enabled,
            permissions: env.permissions.clone(),
            error_code: error_code.map(|c| c.to_string()),
            message: scrub(message),
        }
    }

    /// Render the report as plain `key: value` text.
    pub fn render(report: &SupportReport) -> String {
        report.to_string()
    }
}
