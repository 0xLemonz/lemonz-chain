//! Scrubbed in-memory warning log for the pool.
//!
//! * `WARN` records never contain a `payout_address`, a device token, a device id, a
//!   signature, an auth cookie or any key material — the entry point [`PoolLog::warn`]
//!   only accepts an event code, and [`PoolLog::warn_scrubbed`] runs [`scrub`] over any
//!   free-form detail (bech32 addresses → `<redacted-address>`, hex blobs ≥ 32 chars →
//!   `<redacted-hex>`).
//! * The pool never logs client IPs because it never reads/stores them.

/// Maximum retained log entries.
pub const MAX_LOG_ENTRIES: usize = 4_096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Warn,
}

impl LogLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            LogLevel::Info => "INFO",
            LogLevel::Warn => "WARN",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogRecord {
    pub level: LogLevel,
    pub event: String,
    pub detail: String,
}

impl std::fmt::Display for LogRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.detail.is_empty() {
            write!(f, "[{}] {}", self.level.as_str(), self.event)
        } else {
            write!(
                f,
                "[{}] {} {}",
                self.level.as_str(),
                self.event,
                self.detail
            )
        }
    }
}

/// Scrub addresses, hex tokens and long opaque tokens out of a log detail string.
pub fn scrub(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for token in input.split(|c: char| {
        c.is_whitespace() || matches!(c, ',' | ';' | '=' | '(' | ')' | '[' | ']' | '"' | '\'')
    }) {
        if token.is_empty() {
            continue;
        }
        let lower = token.to_ascii_lowercase();
        let is_redacted = lower.starts_with("zu1")
            || lower.starts_with("zut1")
            || lower.starts_with("zud1")
            || lower.starts_with("zur1")
            || lower.starts_with("tu1")
            || lower.starts_with("tut1")
            || lower.starts_with("tud1")
            || lower.starts_with("tur1")
            || (token.len() >= 32 && token.chars().all(|c| c.is_ascii_hexdigit()))
            || (token.len() >= 24 && !token.chars().any(|c| c.is_ascii_whitespace()));
        if is_redacted {
            if !out.is_empty() && !out.ends_with(' ') {
                out.push(' ');
            }
            out.push_str("<redacted>");
            out.push(' ');
        } else {
            if !out.is_empty() && !out.ends_with(' ') {
                out.push(' ');
            }
            out.push_str(token);
            out.push(' ');
        }
    }
    out.trim_end().to_string()
}

/// Scrubbed pool log (in-memory ring).
#[derive(Clone, Debug, Default)]
pub struct PoolLog {
    entries: Vec<LogRecord>,
}

impl PoolLog {
    pub fn new() -> Self {
        PoolLog {
            entries: Vec::new(),
        }
    }

    fn push(&mut self, record: LogRecord) {
        if self.entries.len() >= MAX_LOG_ENTRIES {
            self.entries.remove(0);
        }
        self.entries.push(record);
    }

    /// Record a static event (no dynamic fields at all — impossible to leak a secret).
    pub fn info(&mut self, event: &'static str) {
        self.push(LogRecord {
            level: LogLevel::Info,
            event: event.to_string(),
            detail: String::new(),
        });
    }

    /// Record a static WARN event (no dynamic fields).
    pub fn warn(&mut self, event: &'static str) {
        self.push(LogRecord {
            level: LogLevel::Warn,
            event: event.to_string(),
            detail: String::new(),
        });
    }

    /// Record a WARN event with free-form detail; the detail is scrubbed so payout
    /// addresses and device tokens/ids can never reach the log.
    pub fn warn_scrubbed(&mut self, event: &'static str, detail: &str) {
        self.push(LogRecord {
            level: LogLevel::Warn,
            event: event.to_string(),
            detail: scrub(detail),
        });
    }

    pub fn entries(&self) -> &[LogRecord] {
        &self.entries
    }

    pub fn warn_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|r| r.level == LogLevel::Warn)
            .count()
    }

    /// Test helper: does any entry contain `needle` verbatim?
    pub fn contains(&self, needle: &str) -> bool {
        self.entries
            .iter()
            .any(|r| r.event.contains(needle) || r.detail.contains(needle))
    }

    pub fn render(&self) -> String {
        self.entries
            .iter()
            .map(|r| r.to_string())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_removes_addresses_and_tokens() {
        let addr = "zud1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
        let token = "0123456789abcdef0123456789abcdef0123456789abcdef";
        let s = scrub(&format!("device={token} payout={addr} count=3"));
        assert!(!s.contains(addr));
        assert!(!s.contains(token));
        assert!(s.contains("count"));
        assert!(s.contains("<redacted>"));
    }

    #[test]
    fn warn_scrubbed_never_stores_payout_address_or_device_token() {
        let mut log = PoolLog::new();
        let addr = "zud1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
        log.warn_scrubbed(
            "replay_detected",
            &format!("payout_address={addr} token=deadbeefdeadbeefdeadbeefdeadbeef"),
        );
        assert!(!log.contains(addr));
        assert!(!log.contains("deadbeefdeadbeefdeadbeefdeadbeef"));
        assert_eq!(log.warn_count(), 1);
    }
}
