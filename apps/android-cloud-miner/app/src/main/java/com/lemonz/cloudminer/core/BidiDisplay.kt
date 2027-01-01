package com.lemonz.cloudminer.core

import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/**
 * Phase 21B — pure bilingual display helpers (no Android/Compose dependency, JVM-tested).
 *
 * Canonical rule (blueprint §2.4):
 *  - untrusted text is sanitized with [TextSanitizer.stripDangerousBidi] FIRST (keeps ZWNJ);
 *  - every technical token (hash, address, URL, error code, number + Latin unit) is then
 *    wrapped in ONE LTR isolate `\u2066 … \u2069` and rendered with `TextDirection.Ltr`,
 *    `FontFamily.Monospace`, `fontFeatureSettings = "tnum"` and `TextAlign.End`.
 *
 * The isolate lives INSIDE the returned string so it can be unit-tested on the JVM and
 * never has to be rebuilt by Compose call sites.
 */

/**
 * Phase 21E — true when a KeyValueRow value is too wide to share one line with its label:
 * a URL (`https://…`), a 64-char hash / long unbreakable technical token (≥24 chars with
 * no whitespace) or long free text (≥40 chars). Those rows are rendered stacked (label on
 * its own line, full LTR value below, copyable) so the label is never squeezed to
 * «Nod / e …» and `https://` never wraps onto its own line.
 */
fun needsStackedValue(value: String): Boolean {
    val v = value.trim()
    if (v.isEmpty() || v == "—") return false
    if (v.contains("://")) return true
    if (v.length >= 40) return true
    if (v.length >= 24 && v.none { it.isWhitespace() }) return true
    return false
}

/** Number + Latin unit as ONE isolated token: `techValue("0", "LEC") == "\u20660 LEC\u2069"`. */
fun techValue(value: String, unit: String? = null, ellipsis: Boolean = false): String {
    val safeValue = TextSanitizer.stripDangerousBidi(value)
    val safeUnit = unit?.let { TextSanitizer.stripDangerousBidi(it).trim() }?.takeIf { it.isNotEmpty() }
    val body = buildString {
        append(safeValue)
        if (safeUnit != null) append(' ').append(safeUnit)
        if (ellipsis) append('\u2026')
    }
    return "\u2066$body\u2069"
}

/** Alias used by copy call sites for a bare technical token. */
fun ltrToken(value: String, ellipsis: Boolean = false): String = techValue(value, null, ellipsis)

/**
 * True when [text] is a single printable-ASCII token without whitespace (hash, address,
 * URL, error code). Persian text, ZWNJ and any space return false.
 */
fun isAsciiToken(text: String): Boolean =
    text.isNotEmpty() && text.all { it.code in 0x21..0x7E }

/** Splits a trailing Latin unit from a numeric value: `"0 LEC"` → `("0", "LEC")`. */
fun splitValueUnit(text: String): Pair<String, String?> {
    val trimmed = text.trim()
    val lastSpace = trimmed.lastIndexOf(' ')
    if (lastSpace > 0) {
        val unit = trimmed.substring(lastSpace + 1)
        if (unit.isNotEmpty() && unit.all { it.isLetter() || it == '%' }) {
            return trimmed.substring(0, lastSpace).trim() to unit
        }
    }
    return trimmed to null
}

/** Masked address for Hero cards: `zu21qf…abcd` (6 head + … + 4 tail). */
fun maskedAddress(address: String, head: Int = 6, tail: Int = 4): String {
    val clean = TextSanitizer.stripDangerousBidi(address).trim()
    if (clean.length <= head + tail + 1) return clean
    return clean.take(head) + "\u2026" + clean.takeLast(tail)
}

/** Latin digits → Persian digits for human-facing Persian copy (never inside techValue). */
fun persianDigits(input: String): String = buildString(input.length) {
    for (c in input) {
        append(if (c in '0'..'9') ('\u06F0' + (c - '0')) else c)
    }
}

private val UTC_SHORT_FORMAT: DateTimeFormatter =
    DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'UTC'").withZone(ZoneOffset.UTC)

/** Short UTC timestamp: `2026-12-30 12:00 UTC`. */
fun utcShort(epochSec: Long): String = try {
    UTC_SHORT_FORMAT.format(Instant.ofEpochSecond(epochSec))
} catch (_: Exception) {
    epochSec.toString()
}

/** Human relative time for Hero cards: «الان» / «۳ دقیقه پیش» / «۲ ساعت پیش» / UTC date. */
fun humanAgo(nowSec: Long, thenSec: Long): String {
    val diff = nowSec - thenSec
    if (diff <= 0L) return "الان"
    if (diff < 60L) return "الان"
    val minutes = diff / 60L
    if (minutes < 60L) return persianDigits(minutes.toString()) + " دقیقه پیش"
    val hours = minutes / 60L
    if (hours < 24L) return persianDigits(hours.toString()) + " ساعت پیش"
    return utcShort(thenSec)
}

// ─────────────────────────────── Orb mood / Home headline (pure) ───────────────────────────────

/** Mood of the live `LemonzCoreOrb` (ZK Eclipse hero). */
enum class OrbMood { BOOTING, DEPLOYING, LIVE, MINING, FINALIZING, SLEEPING, PAUSED, OK, WARN, ERROR, OFFLINE }

/** Coarse onboarding stage used by the pure mood mapping. */
enum class OrbStage { BOOTING, DEPLOYING, MONITOR }

/**
 * Deterministic mood selection. Precedence:
 * offline → error code → miner paused → deploy running → booting → (monitor) finalizing /
 * registry failure (WARN) / mining / live / sleeping.
 */
fun orbMoodFor(
    stage: OrbStage = OrbStage.MONITOR,
    hasMiner: Boolean = true,
    hasNode: Boolean = false,
    offline: Boolean = false,
    paused: Boolean = false,
    errorCode: String? = null,
    height: Long = 0L,
    finalizing: Boolean = false,
    registryOk: Boolean? = null,
): OrbMood {
    if (offline) return OrbMood.OFFLINE
    if (!errorCode.isNullOrBlank()) return OrbMood.ERROR
    if (paused && hasMiner) return OrbMood.PAUSED
    if (stage == OrbStage.DEPLOYING) return OrbMood.DEPLOYING
    if (stage == OrbStage.BOOTING) return OrbMood.BOOTING
    if (finalizing) return OrbMood.FINALIZING
    if (registryOk == false) return OrbMood.WARN
    if (hasMiner) return OrbMood.MINING
    if (hasNode) return OrbMood.LIVE
    return if (height > 0L) OrbMood.OK else OrbMood.SLEEPING
}

/** Semantic tone of a status chip/headline (never color-only in the UI). */
enum class HeadlineTone { NEUTRAL, OK, WARN, ERROR }

/** Keys of the Home hero headline (Persian copy lives in the UI layer / [homeHeadlineFa]). */
enum class HomeHeadlineKey {
    READY_FOR_NEXT_CRON,
    REGISTRY_VERIFIED,
    REGISTRY_FAILED,
    CHAIN_LIVE,
    WAITING_FIRST_RESPONSE,
    MINER_PAUSED,
    OFFLINE,
    ERROR,
}

data class HomeHeadline(val key: HomeHeadlineKey, val tone: HeadlineTone)

/**
 * Honest Home hero headline. A cold-isolate `registry_ok = null` with a live chain
 * (`height > 0`) is the calm «آمادهٔ کرون بعدی» state — NEVER a warning. Amber is reserved
 * for a real `registry_ok == false`.
 */
fun homeHeadlineFor(
    offline: Boolean = false,
    errorCode: String? = null,
    paused: Boolean = false,
    hasMiner: Boolean = true,
    registryOk: Boolean? = null,
    height: Long = 0L,
): HomeHeadline {
    if (offline) return HomeHeadline(HomeHeadlineKey.OFFLINE, HeadlineTone.NEUTRAL)
    if (!errorCode.isNullOrBlank()) return HomeHeadline(HomeHeadlineKey.ERROR, HeadlineTone.ERROR)
    if (paused && hasMiner) return HomeHeadline(HomeHeadlineKey.MINER_PAUSED, HeadlineTone.WARN)
    if (registryOk == false) return HomeHeadline(HomeHeadlineKey.REGISTRY_FAILED, HeadlineTone.WARN)
    if (registryOk == true) return HomeHeadline(HomeHeadlineKey.REGISTRY_VERIFIED, HeadlineTone.OK)
    if (height > 0L) return HomeHeadline(HomeHeadlineKey.READY_FOR_NEXT_CRON, HeadlineTone.NEUTRAL)
    return HomeHeadline(HomeHeadlineKey.WAITING_FIRST_RESPONSE, HeadlineTone.NEUTRAL)
}

/**
 * Honest tri-state registry label used by the Home / Miner details (Phase 21B A-04).
 * `null` + `registryKnown == false` is a cold isolate — NEVER coerced to `false`.
 */
fun registryStateLabel(registryOk: Boolean?, registryKnown: Boolean = false): String = when (registryOk) {
    true -> "true"
    false -> "false"
    null -> if (registryKnown) "unknown" else "cold-isolate"
}

/** Latin boolean token for detail rows. */
fun boolLabel(value: Boolean): String = if (value) "true" else "false"

/** Persian copy for each headline key (single source; the UI just renders it). */
fun homeHeadlineFa(key: HomeHeadlineKey): String = when (key) {
    HomeHeadlineKey.READY_FOR_NEXT_CRON -> "آمادهٔ کرون بعدی — بلاک روی زنجیره فعال است"
    HomeHeadlineKey.REGISTRY_VERIFIED -> "Registry تأیید شد"
    HomeHeadlineKey.REGISTRY_FAILED -> "Registry پاسخ نداد — کرون بعدی دوباره تلاش می‌کند"
    HomeHeadlineKey.CHAIN_LIVE -> "زنجیره روشن است"
    HomeHeadlineKey.WAITING_FIRST_RESPONSE -> "در انتظار اولین پاسخ…"
    HomeHeadlineKey.MINER_PAUSED -> "ماینر متوقف است (PAUSED)"
    HomeHeadlineKey.OFFLINE -> "آفلاین — آخرین وضعیت ذخیره‌شده"
    HomeHeadlineKey.ERROR -> "خطا در ارتباط"
}
