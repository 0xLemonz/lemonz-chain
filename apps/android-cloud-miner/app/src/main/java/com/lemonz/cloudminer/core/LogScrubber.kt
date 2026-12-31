package com.lemonz.cloudminer.core

/**
 * Log scrubber: client-side WARN/info logs must never contain bech32m addresses
 * (`zu…/tu…`), long hex tokens (device ids, signatures, txids), bearer tokens,
 * Cloudflare/Supabase API tokens or deploy secrets.
 * Mirrors the pool's `lec-pool::log::scrub`; extended for Cloud-LEC Phase 7 (S-04).
 */
object LogScrubber {
    private val bech32 = Regex("(?i)\\b(zu|zut|zud|zur|tu|tut|tud|tur)1[02-9ac-hj-np-z]{20,}\\b")
    private val longHex = Regex("(?i)\\b[0-9a-f]{32,}\\b")
    private val longToken = Regex("\\b[A-Za-z0-9_\\-+/=]{40,}\\b")
    private val authorizationHeader = Regex("(?i)\\bAuthorization\\s*[:=]\\s*[^\\s,;]+")
    private val bearerToken = Regex("(?i)\\bBearer\\s+[A-Za-z0-9._~+/=\\-]+")
    private val supabaseToken = Regex("\\bsbp_(?:fc)?[A-Za-z0-9_\\-]{4,}")
    private val cloudflareToken = Regex("\\b(?:cf|CF)_[A-Za-z0-9_\\-]{6,}")
    private val keyValueSecret = Regex(
        "(?i)\\b(spending_key|view_key|seed|ivk|ovk|qsk|private_key|secret|" +
            "node_key|miner_secret_seed|supabase_service_role_key|cf_analytics_token)" +
            "\\s*[:=]\\s*[^\\s,;\"}]+",
    )

    fun scrub(message: String): String {
        var out = message
        out = bearerToken.replace(out, "Bearer [REDACTED]")
        out = authorizationHeader.replace(out, "Authorization: [REDACTED]")
        out = keyValueSecret.replace(out, "$1=<redacted>")
        out = supabaseToken.replace(out, "[REDACTED]")
        out = bech32.replace(out, "<redacted-address>")
        out = longHex.replace(out, "<redacted-hex>")
        out = longToken.replace(out, "<redacted-token>")
        out = cloudflareToken.replace(out, "[REDACTED]")
        return out
    }

    fun safeWarn(event: String, detail: String): String =
        "[WARN] $event: ${scrub(detail)}"
}
