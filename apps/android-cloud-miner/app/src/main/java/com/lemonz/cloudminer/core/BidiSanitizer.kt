package com.lemonz.cloudminer.core

/**
 * Display-string sanitizer for non-address user text (memos, labels, device/pool names,
 * messages, node ids) — port of `apps/web/packages/ui/src/bidi.ts`.
 *
 * A hostile string carrying Unicode bidi controls can visually reorder rendered text
 * (Trojan-Source / spoofed-address attack), so every label/memo rendered in the UI is
 * passed through [stripDangerousBidi]. ZWNJ (U+200C) is intentionally PRESERVED so
 * Persian text stays correct (e.g. «می‌رود»).
 */
object TextSanitizer {
    /** Bidi controls kept intact (ZWNJ/ZWJ allowed for Persian/Arabic shaping). */
    private val BIDI_CONTROL_CHARS = Regex("[\\u061C\\u200E\\u200F\\u202A-\\u202E\\u2066-\\u2069\\u2060\\uFEFF]")

    /** Bidi controls + invisible zero-width spoof chars — preserves ZWNJ (U+200C). */
    private val DANGEROUS_BIDI_ZW = Regex("[\\u200B\\u200D\\u200E\\u200F\\u061C\\u202A-\\u202E\\u2060\\u2066-\\u2069\\uFEFF]")

    /** C0/C1 control chars that must never reach rendered text (TAB/LF/CR allowed). */
    private val C0_C1_CONTROLS = Regex("[\\u0000-\\u0008\\u000B\\u000C\\u000E-\\u001F\\u007F-\\u009F]")

    /** Remove bidi control characters (ZWNJ/ZWJ are preserved). */
    fun stripBidiControls(input: String): String = input.replace(BIDI_CONTROL_CHARS, "")

    /**
     * Shared sanitizer for non-address user text: strips bidi controls + zero-width
     * spoof chars (U+200B, U+200D, U+200E, U+200F, U+061C, U+202A–U+202E, U+2060,
     * U+2066–U+2069, U+FEFF) while KEEPING ZWNJ (U+200C).
     */
    fun stripDangerousBidi(input: String): String = input.replace(DANGEROUS_BIDI_ZW, "")

    /** True when the text contains any bidi control character. */
    fun hasBidiControls(input: String): Boolean = BIDI_CONTROL_CHARS.containsMatchIn(input)

    /** Single-line label sanitizer (bidi-free, C0/C1-free, trimmed, bounded). */
    fun sanitizeLabel(input: String, maxLength: Int = 64): String {
        val out = stripDangerousBidi(input)
            .replace(Regex("[\\r\\n\\t]+"), " ")
            .replace(C0_C1_CONTROLS, "")
            .trim()
        return if (out.length > maxLength) out.substring(0, maxOf(0, maxLength)) else out
    }

    /** Full display sanitizer: strips bidi controls + C0/C1 controls, collapses CRLF to LF. */
    fun sanitizeDisplayText(input: String, maxLength: Int? = null): String {
        var out = stripDangerousBidi(stripBidiControls(input))
            .replace(Regex("\\r\\n?"), "\n")
            .replace(C0_C1_CONTROLS, "")
        if (maxLength != null && maxLength >= 0 && out.length > maxLength) {
            out = out.substring(0, maxLength)
        }
        return out
    }

    /** Sanitize a memo (single-line friendly, bidi-free, capped). */
    fun sanitizeMemoText(input: String, maxLength: Int = 1024): String =
        sanitizeDisplayText(input, maxLength).replace(Regex("\\n+"), " ").trim()

    /**
     * Address/label pre-flight: strips dangerous bidi + invisible chars and trims.
     * A pasted address with hidden bidi controls is revealed before validation; the
     * validator itself still rejects any non-ASCII character fail-closed (`E-0804`).
     */
    fun sanitizeAddressInput(input: String): String = stripDangerousBidi(input).trim()
}

/** Top-level aliases matching the shared web sanitizer names. */
fun stripDangerousBidi(input: String): String = TextSanitizer.stripDangerousBidi(input)
fun sanitizeLabel(input: String, maxLength: Int = 64): String = TextSanitizer.sanitizeLabel(input, maxLength)
fun sanitizeMemoText(input: String, maxLength: Int = 1024): String = TextSanitizer.sanitizeMemoText(input, maxLength)

/** Alias used by Compose ViewModels (CI run 52851880710 failed here on an unresolved import). */
fun sanitizeAddressInput(input: String): String = TextSanitizer.sanitizeAddressInput(input)

/**
 * Wrap an ASCII identifier (zu… address, txid, hash, URL) in a Unicode LTR isolate
 * (U+2066 … U+2069) so RTL/Persian paragraphs render it left-to-right without reordering
 * its characters or the trailing ellipsis. This is a display-only wrapper applied AFTER
 * [stripDangerousBidi] — input sanitizers still strip isolates from untrusted text.
 */
fun isolateLtrDisplay(value: String): String = "\u2066$value\u2069"
