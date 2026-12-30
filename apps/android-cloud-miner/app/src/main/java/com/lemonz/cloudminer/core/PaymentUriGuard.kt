package com.lemonz.cloudminer.core

import java.net.URLDecoder
import java.util.Locale

/** Outcome of parsing an incoming payment URI intent (`lemonz:` / ZIP-321). */
sealed class PaymentUriResult {
    data class Accepted(
        val scheme: String,
        val address: String,
        val amountLem: Long?,
        val memo: String?,
        val sanitizedUri: String,
    ) : PaymentUriResult()

    data class Rejected(val code: String, val reason: String) : PaymentUriResult()
}

/**
 * Incoming payment-intent guard (security checklist #577 item 1 / ZIP-321).
 *
 * Every incoming `lemonz:` / `zcash:` URI is passed through [TextSanitizer.stripDangerousBidi]
 * BEFORE display or parsing (a hidden RLO/LRM can masquerade an address), control characters
 * are rejected, and a URI carrying more than one recipient (ZIP-321 multi-payment) is
 * rejected fail-closed (`E-0404`, cf. zodl-android#2217). Transparent `tu…` recipients are
 * rejected with `E-0401` (Shielded Payout Only).
 */
object PaymentUriGuard {
    const val MAX_URI_CHARS = 4096
    private const val MAX_MEMO_CHARS = 512
    private const val LEM_PER_LEC = 100_000_000L

    fun parse(raw: String?): PaymentUriResult {
        if (raw == null) return PaymentUriResult.Rejected("E-0404", "empty payment URI")
        val clean = TextSanitizer.stripDangerousBidi(raw).trim()
        if (clean.isEmpty()) return PaymentUriResult.Rejected("E-0404", "empty payment URI")
        if (clean.length > MAX_URI_CHARS) return PaymentUriResult.Rejected("E-0404", "payment URI too long")
        if (clean.any { it.code < 0x20 || it.code == 0x7F }) {
            return PaymentUriResult.Rejected("E-0404", "payment URI contains control characters")
        }
        val colon = clean.indexOf(':')
        if (colon <= 0) return PaymentUriResult.Rejected("E-0404", "missing URI scheme")
        val scheme = clean.substring(0, colon).lowercase(Locale.US)
        if (scheme != "lemonz" && scheme != "zcash") {
            return PaymentUriResult.Rejected("E-0404", "unsupported URI scheme: $scheme")
        }
        val rest = clean.substring(colon + 1)
        val pathPart = rest.substringBefore('?')
        val queryPart = if (rest.contains('?')) rest.substringAfter('?') else ""
        val firstAddress = pathPart.substringBefore('/').trim()
        val params = parseQuery(queryPart)

        // ZIP-321: path address is recipient #1; each additional `address=` param is another.
        val extraAddresses = params.filter { it.first == "address" }.map { it.second }
        val recipientCount = (if (firstAddress.isNotEmpty()) 1 else 0) + extraAddresses.size
        if (recipientCount > 1) {
            return PaymentUriResult.Rejected(
                "E-0404",
                "multi-payment URI rejected: $recipientCount recipients (one recipient per payment)",
            )
        }
        val address = (if (firstAddress.isNotEmpty()) firstAddress else extraAddresses.firstOrNull().orEmpty()).trim()
        if (address.isEmpty()) return PaymentUriResult.Rejected("E-0404", "payment URI has no recipient address")
        val hrpLen = address.lastIndexOf('1').let { if (it > 0) it else address.length }
        val hrp = address.substring(0, hrpLen).lowercase(Locale.US)
        if (hrp == "tu" || hrp == "tut" || hrp == "tud" || hrp == "tur") {
            return PaymentUriResult.Rejected("E-0401", "transparent tu… address rejected: shielded zu… only")
        }
        if (hrp != "zu" && hrp != "zut" && hrp != "zud" && hrp != "zur") {
            return PaymentUriResult.Rejected("E-0804", "not a shielded zu… address")
        }
        val amountRaw = params.firstOrNull { it.first == "amount" }?.second
        val amountLem = if (amountRaw == null) null else parseLem(amountRaw)
            ?: return PaymentUriResult.Rejected("E-0404", "invalid amount")
        val memoRaw = params.firstOrNull { it.first == "memo" }?.second
        val memo = if (memoRaw == null) null else TextSanitizer.sanitizeMemoText(memoRaw, MAX_MEMO_CHARS)
        return PaymentUriResult.Accepted(
            scheme = scheme,
            address = address,
            amountLem = amountLem,
            memo = memo,
            sanitizedUri = clean,
        )
    }

    private fun parseQuery(query: String): List<Pair<String, String>> {
        if (query.isEmpty()) return emptyList()
        return query.split('&').mapNotNull { part ->
            if (part.isEmpty()) return@mapNotNull null
            val idx = part.indexOf('=')
            val rawKey = if (idx >= 0) part.substring(0, idx) else part
            val rawVal = if (idx >= 0) part.substring(idx + 1) else ""
            key(rawKey) to decode(rawVal)
        }
    }

    private fun key(s: String): String = decode(s).lowercase(Locale.US)

    private fun decode(s: String): String = try {
        URLDecoder.decode(s, "UTF-8")
    } catch (_: Exception) {
        s
    }

    /** Decimal LEC with up to 8 fractional digits → lem (Long); null when malformed. */
    fun parseLem(text: String): Long? {
        val t = text.trim()
        if (t.isEmpty()) return null
        if (!Regex("^\\d{1,15}(\\.\\d{1,8})?$").matches(t)) return null
        val whole = t.substringBefore('.').toLongOrNull() ?: return null
        val fracStr = t.substringAfter('.', "").padEnd(8, '0').take(8)
        val frac = if (fracStr.isEmpty()) 0L else fracStr.toLongOrNull() ?: return null
        // Overflow guard (Phase 6): `whole * 1e8` silently wraps past Long.MAX_VALUE for
        // amounts above 92,233,720,368 LEC — a hostile URI could turn a huge "amount" into
        // a small or negative lem value. Use exact arithmetic and reject anything that
        // overflows or is non-positive (parity with the web `parseAmountLem`: `lem > 0`).
        return try {
            val lem = Math.addExact(Math.multiplyExact(whole, LEM_PER_LEC), frac)
            if (lem <= 0L) null else lem
        } catch (_: ArithmeticException) {
            null
        }
    }
}
