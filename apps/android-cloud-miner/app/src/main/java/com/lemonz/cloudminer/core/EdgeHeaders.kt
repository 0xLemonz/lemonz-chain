package com.lemonz.cloudminer.core

import java.net.URI
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import java.util.Locale

/**
 * Cloud-LEC edge headers (`X-LEC-Load`, `X-LEC-Quota`, `X-LEC-Failover`,
 * `X-LEC-Node`, `X-LEC-Genesis`, `X-LEC-Cache`) — parser + backoff policy.
 *
 * Byte-for-byte behavioural parity with the web client (`apps/web/packages/core/src/load-header.ts`)
 * and the Cloud-LEC edge (`apps/cloud/src/worker.ts` / `quota-lease.ts`). Locked thresholds:
 *
 *   - `ok`                : < 65%  → proceed at the base interval
 *   - `warn`              : >= 65% → 2x backoff with ±20% jitter
 *                                    (`delay = round(base * 2 * (0.8 + 0.4 * rand))`)
 *   - `limit` / `shed`    : >= 85% → stop automatic polling / failover to the advertised https origin
 *   - `paused`            : alias of `shed` (>= 95% on the edge)
 *   - unknown load value  : fail-closed failover (never silently treated as `ok`)
 *
 * The parser rejects malformed values rather than guessing: a bad `X-LEC-Quota` is `null`,
 * and an `X-LEC-Failover` that is not a strict https origin (credentials, path, query, hash
 * rejected) is recorded as [LoadHeaderInfo.failoverRejected] and never used.
 */
enum class LoadLevel(val wire: String) {
    OK("ok"),
    WARN("warn"),
    LIMIT("limit"),
    SHED("shed"),
    UNKNOWN("unknown");

    val isShedOrLimit: Boolean get() = this == LIMIT || this == SHED

    companion object {
        fun parse(raw: String?): LoadLevel {
            if (raw == null) return UNKNOWN
            return when (raw.trim().lowercase(Locale.US)) {
                "ok" -> OK
                "warn" -> WARN
                "limit" -> LIMIT
                "shed", "paused" -> SHED
                else -> UNKNOWN
            }
        }
    }
}

/**
 * Parsed `X-LEC-Quota: read=<pct>;write=<pct>;req=<pct>;reset=<unix>` (percentages 0..100).
 * Phase 7 adds the optional `solo=<pct>` field (solo-miner ledger share); older edges omit it.
 */
data class LoadQuota(
    val read: Int,
    val write: Int,
    val req: Int,
    val reset: Long,
    val soloPct: Int? = null,
) {
    val maxPct: Int get() = maxOf(read, write, req)
}

/** Parsed edge headers of one response. */
data class LoadHeaderInfo(
    val level: LoadLevel,
    val raw: String?,
    val quota: LoadQuota?,
    val failoverUrl: String?,
    val failoverRejected: Boolean,
    val nodeId: String?,
    val genesis: String?,
    val cache: String?,
)

enum class PolicyKind { PROCEED, BACKOFF, FAILOVER }

data class LoadPolicyDecision(
    val kind: PolicyKind,
    val multiplier: Int,
    val delayMs: Long,
    val jitter: Double?,
    val reason: String,
)

data class PollingDecision(
    val stop: Boolean,
    val delayMs: Long,
    val reason: String,
)

object EdgeHeaders {
    const val LOAD_WARN_PCT: Int = 65
    const val LOAD_LIMIT_PCT: Int = 85

    private const val HEADER_LOAD = "x-lec-load"
    private const val HEADER_QUOTA = "x-lec-quota"
    private const val HEADER_FAILOVER = "x-lec-failover"
    private const val HEADER_NODE = "x-lec-node"
    private const val HEADER_GENESIS = "x-lec-genesis"
    private const val HEADER_CACHE = "x-lec-cache"
    private const val HEADER_RETRY_AFTER = "retry-after"

    private val PCT_RE = Regex("^\\d{1,3}$")
    private val RESET_RE = Regex("^\\d{1,12}$")
    private val DELTA_RE = Regex("^\\d{1,9}$")
    private val CONTROL_OR_SPACE_RE = Regex("[\\u0000-\\u001F\\u007F\\s]")
    private val SECRET_PATH_RE = Regex("viewkey|view_key|ivk|ovk|fvk|seed|mnemonic", RegexOption.IGNORE_CASE)

    /** Case-insensitive header lookup on a plain header map (keys lowercased by the transport). */
    private fun lookup(headers: Map<String, String>, name: String): String? {
        headers[name]?.let { return it }
        for ((k, v) in headers) {
            if (k.equals(name, ignoreCase = true)) return v
        }
        return null
    }

    /** Strict https origin: `https://host[:port]` only — no userinfo, path, query or fragment. */
    fun isHttpsOrigin(value: String): Boolean {
        return try {
            val u = URI(value.trim())
            if (!"https".equals(u.scheme, ignoreCase = true)) return false
            if (u.rawUserInfo != null) return false
            val path = u.rawPath ?: ""
            if (path.isNotEmpty() && path != "/") return false
            if (u.rawQuery != null || u.rawFragment != null) return false
            !u.host.isNullOrEmpty()
        } catch (_: Exception) {
            false
        }
    }

    /** True only for an absolute `https://host…` URL. */
    fun isHttpsUrl(value: String): Boolean {
        return try {
            val u = URI(value.trim())
            "https".equals(u.scheme, ignoreCase = true) && !u.host.isNullOrEmpty()
        } catch (_: Exception) {
            false
        }
    }

    /** Loopback http/https URL: 127.0.0.1, localhost or [::1] only (BYOC `wrangler dev`). */
    fun isLoopbackUrl(value: String): Boolean {
        return try {
            val u = URI(value.trim())
            val scheme = u.scheme?.lowercase(Locale.US)
            if (scheme != "http" && scheme != "https") return false
            val host = u.host?.lowercase(Locale.US) ?: return false
            host == "127.0.0.1" || host == "localhost" || host == "[::1]" || host == "::1"
        } catch (_: Exception) {
            false
        }
    }

    /** Tor route: loopback proxy/sidecar OR an explicit https .onion host. */
    fun isTorRouteUrl(value: String): Boolean {
        if (isLoopbackUrl(value)) return true
        return try {
            val u = URI(value.trim())
            val host = u.host?.lowercase(Locale.US) ?: return false
            "https".equals(u.scheme, ignoreCase = true) &&
                host.endsWith(".onion") && host.length > ".onion".length
        } catch (_: Exception) {
            false
        }
    }

    /** Normalised origin (`scheme://host[:port]`) of an https URL, or null when invalid. */
    fun httpsOrigin(value: String): String? {
        if (!isHttpsUrl(value)) return null
        val u = URI(value.trim())
        val port = if (u.port > 0) ":${u.port}" else ""
        return "https://${u.host.lowercase(Locale.US)}$port"
    }

    /**
     * Same-origin API path guard (mirrors web `assertSafeApiPath`): absolute path, no
     * protocol-relative `//host`, no backslash, no control/space characters, and no secret
     * names in the URL. Violations throw [TransportBlockedException] `E-0404`.
     */
    fun assertSafeApiPath(path: String) {
        if (!path.startsWith("/") || path.startsWith("//") || path.contains('\\')) {
            throw TransportBlockedException("E-0404", "API path must be an absolute same-origin path")
        }
        if (CONTROL_OR_SPACE_RE.containsMatchIn(path)) {
            throw TransportBlockedException("E-0404", "API path contains control characters")
        }
        if (SECRET_PATH_RE.containsMatchIn(path)) {
            throw TransportBlockedException("E-0404", "secrets are never allowed in URLs")
        }
    }

    /** Parse `read=<pct>;write=<pct>;req=<pct>;reset=<unix>`; null when malformed. */
    fun parseQuotaHeader(value: String?): LoadQuota? {
        if (value == null || value.trim().isEmpty()) return null
        var read: Int? = null
        var write: Int? = null
        var req: Int? = null
        var reset: Long? = null
        var solo: Int? = null
        for (part in value.split(";")) {
            val idx = part.indexOf('=')
            if (idx <= 0) continue
            val k = part.substring(0, idx).trim()
            val v = part.substring(idx + 1).trim()
            if (v.isEmpty()) continue
            when (k) {
                "read", "write", "req", "solo" -> {
                    if (!PCT_RE.matches(v)) return null
                    val n = v.toIntOrNull() ?: return null
                    if (n < 0 || n > 100) return null
                    when (k) {
                        "read" -> read = n
                        "write" -> write = n
                        "req" -> req = n
                        "solo" -> solo = n
                    }
                }
                "reset" -> {
                    if (!RESET_RE.matches(v)) return null
                    val n = v.toLongOrNull() ?: return null
                    if (n < 0) return null
                    reset = n
                }
                else -> Unit
            }
        }
        if (read == null || write == null || req == null || reset == null) return null
        return LoadQuota(read = read, write = write, req = req, reset = reset, soloPct = solo)
    }

    /** Derive the load level from quota percentages (ok < 65 · warn >= 65 · limit >= 85). */
    fun deriveLevelFromQuota(quota: LoadQuota?): LoadLevel? {
        if (quota == null) return null
        val max = quota.maxPct
        if (max >= LOAD_LIMIT_PCT) return LoadLevel.LIMIT
        if (max >= LOAD_WARN_PCT) return LoadLevel.WARN
        return LoadLevel.OK
    }

    /** Parse every `X-LEC-*` edge header of a response. */
    fun parse(headers: Map<String, String>): LoadHeaderInfo {
        val rawLoad = lookup(headers, HEADER_LOAD)
        val raw = rawLoad?.trim()
        val quota = parseQuotaHeader(lookup(headers, HEADER_QUOTA))
        var level = LoadLevel.parse(rawLoad)
        if (level == LoadLevel.UNKNOWN && quota != null) {
            level = deriveLevelFromQuota(quota) ?: LoadLevel.UNKNOWN
        }
        val failoverRaw = lookup(headers, HEADER_FAILOVER)?.trim()
        var failoverUrl: String? = null
        var failoverRejected = false
        if (!failoverRaw.isNullOrEmpty()) {
            if (isHttpsOrigin(failoverRaw)) {
                failoverUrl = httpsOrigin(failoverRaw)
            } else {
                failoverRejected = true
            }
        }
        val node = lookup(headers, HEADER_NODE)
        val genesis = lookup(headers, HEADER_GENESIS)
        val cache = lookup(headers, HEADER_CACHE)
        return LoadHeaderInfo(
            level = level,
            raw = raw,
            quota = quota,
            failoverUrl = failoverUrl,
            failoverRejected = failoverRejected,
            nodeId = node?.trim()?.take(32),
            genesis = genesis?.trim()?.take(128),
            cache = cache?.trim()?.take(32),
        )
    }

    /** Parse `Retry-After` (delta seconds or HTTP-date) into seconds; null when absent/invalid. */
    fun parseRetryAfter(value: String?, nowMs: Long = System.currentTimeMillis()): Long? {
        if (value == null) return null
        val v = value.trim()
        if (v.isEmpty()) return null
        if (DELTA_RE.matches(v)) return v.toLongOrNull()
        return try {
            val t = ZonedDateTime.parse(v, DateTimeFormatter.RFC_1123_DATE_TIME).toInstant().toEpochMilli()
            maxOf(0L, kotlin.math.ceil((t - nowMs) / 1000.0).toLong())
        } catch (_: Exception) {
            null
        }
    }

    /** Retry-After seconds from a response header map (case-insensitive). */
    fun retryAfterFrom(headers: Map<String, String>, nowMs: Long = System.currentTimeMillis()): Long? =
        parseRetryAfter(lookup(headers, HEADER_RETRY_AFTER), nowMs)

    /**
     * Map an `X-LEC-Load` value to the client pacing rule (mirrors `byoc-miner.ts`):
     *   - ok / null / empty        -> proceed at base interval
     *   - warn (>= 65%)            -> 2x backoff with ±20% jitter
     *   - limit / shed (>= 85%)    -> failover / stop
     *   - unknown value            -> fail-closed failover
     */
    fun computeLoadPolicy(
        loadRaw: String?,
        baseIntervalMs: Long,
        random: () -> Double = { Math.random() },
    ): LoadPolicyDecision {
        val load = (loadRaw ?: "ok").trim().lowercase(Locale.US)
        if (load == "ok" || load.isEmpty()) {
            return LoadPolicyDecision(PolicyKind.PROCEED, 1, 0L, null, "ok (<65%)")
        }
        if (load == "warn") {
            val r = random().coerceIn(0.0, 1.0)
            val jitter = 0.8 + 0.4 * r // ±20%
            val delayMs = maxOf(0L, Math.round(baseIntervalMs * 2.0 * jitter))
            return LoadPolicyDecision(
                PolicyKind.BACKOFF,
                2,
                delayMs,
                jitter,
                "warn (>=65%) -> 2x backoff ±20% jitter",
            )
        }
        if (load == "limit" || load == "shed" || load == "paused") {
            return LoadPolicyDecision(PolicyKind.FAILOVER, 0, 0L, null, "$load (>=85%) -> failover/stop")
        }
        return LoadPolicyDecision(
            PolicyKind.FAILOVER,
            0,
            0L,
            null,
            "unknown X-LEC-Load=$load -> fail-closed failover",
        )
    }

    /**
     * UI polling decision from a parsed [LoadHeaderInfo]:
     *   - ok / unknown (server sends no load headers) -> poll at base interval
     *   - warn  -> poll at 2x base ±20% jitter
     *   - limit / shed -> STOP automatic polling and surface the failover origin (read-only)
     */
    fun pollingDecision(
        info: LoadHeaderInfo?,
        baseIntervalMs: Long,
        random: () -> Double = { Math.random() },
    ): PollingDecision {
        val level = info?.level ?: LoadLevel.UNKNOWN
        return when (level) {
            LoadLevel.OK, LoadLevel.UNKNOWN ->
                PollingDecision(false, maxOf(0L, baseIntervalMs), "${level.wire} -> base interval")
            LoadLevel.WARN -> {
                val r = random().coerceIn(0.0, 1.0)
                val delayMs = maxOf(0L, Math.round(baseIntervalMs * 2.0 * (0.8 + 0.4 * r)))
                PollingDecision(false, delayMs, "warn (>=65%) -> 2x interval ±20% jitter")
            }
            LoadLevel.LIMIT, LoadLevel.SHED -> {
                val fo = info?.failoverUrl
                val reason = if (fo != null) {
                    "${level.wire} (>=85%) -> polling stopped; failover $fo"
                } else {
                    "${level.wire} (>=85%) -> polling stopped (read-only / failover)"
                }
                PollingDecision(true, 0L, reason)
            }
        }
    }
}
