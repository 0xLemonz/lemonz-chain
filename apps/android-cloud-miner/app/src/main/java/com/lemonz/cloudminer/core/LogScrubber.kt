package com.lemonz.cloudminer.core

/**
 * Log scrubber: client-side WARN/info logs must never contain bech32m addresses
 * (`zu…/tu…`), long hex tokens (device ids, signatures, txids), or bearer tokens.
 * Mirrors the pool's `lec-pool::log::scrub`.
 */
object LogScrubber {
    private val bech32 = Regex("(?i)\\b(zu|zut|zud|zur|tu|tut|tud|tur)1[02-9ac-hj-np-z]{20,}\\b")
    private val longHex = Regex("(?i)\\b[0-9a-f]{32,}\\b")
    private val longToken = Regex("\\b[A-Za-z0-9_\\-+/=]{40,}\\b")
    private val keyValueSecret = Regex("(?i)\\b(spending_key|view_key|seed|ivk|ovk|qsk|private_key|secret)\\s*[:=]\\s*[^\\s,;]+")

    fun scrub(message: String): String {
        var out = message
        out = keyValueSecret.replace(out, "$1=<redacted>")
        out = bech32.replace(out, "<redacted-address>")
        out = longHex.replace(out, "<redacted-hex>")
        out = longToken.replace(out, "<redacted-token>")
        return out
    }

    fun safeWarn(event: String, detail: String): String =
        "[WARN] $event: ${scrub(detail)}"
}
