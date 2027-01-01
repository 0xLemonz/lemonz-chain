package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.TextSanitizer
import com.lemonz.cloudminer.core.sanitizeLabel
import com.lemonz.cloudminer.core.sanitizeMemoText
import com.lemonz.cloudminer.core.stripDangerousBidi
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BidiSanitizerTest {
    @Test
    fun stripsDangerousBidiAndZeroWidthChars() {
        // RLO/PDF (U+202E/U+202C), LRM/RLM, ALM, zero-width space, ZWJ, word joiner,
        // bidi isolates, BOM — all removed.
        val hostile = "x\u202Ey\u200Bz\u200D\u200E\u200F\u061C\u2060\u2066\u2069\uFEFFw"
        assertEquals("xyzw", stripDangerousBidi(hostile))
        assertEquals("xyzw", TextSanitizer.stripDangerousBidi(hostile))
        assertTrue(TextSanitizer.hasBidiControls("a\u202Eb"))
        assertFalse(TextSanitizer.hasBidiControls("plain"))
    }

    @Test
    fun preservesPersianZwnj() {
        // ZWNJ U+200C must survive so Persian words like «می‌رود» stay correct.
        val fa = "می\u200Cرود"
        assertEquals(fa, stripDangerousBidi(fa))
        assertEquals(fa, sanitizeLabel(fa, 64))
        assertEquals(fa, sanitizeMemoText(fa))
    }

    @Test
    fun sanitizeLabelCollapsesWhitespaceControlsAndCapsLength() {
        val raw = "  \u202Ehello\r\n\tworld\u0000\u0007  "
        assertEquals("hello world", sanitizeLabel(raw, 64))
        assertEquals("hello", sanitizeLabel("hello world", 5))
        assertEquals("", sanitizeLabel("   ", 64))
        // 64-char default cap.
        assertEquals(64, sanitizeLabel("a".repeat(200)).length)
    }

    @Test
    fun displayAndMemoSanitizersKeepPrintableText() {
        val display = TextSanitizer.sanitizeDisplayText("a\u202Eb\r\nc\u0001d")
        assertEquals("ab\ncd", display)
        assertEquals("ab", TextSanitizer.sanitizeDisplayText("abcdef", 2))
        assertEquals("memo one two", TextSanitizer.sanitizeMemoText("memo one\n\ntwo\u200B"))
    }

    @Test
    fun addressInputStripsHiddenBidiBeforeValidation() {
        // A pasted address carrying a hidden bidi control is cleaned before validation;
        // the validator itself still rejects any non-ASCII remainder (E-0804).
        val clean = TextSanitizer.sanitizeAddressInput("  zud1abc\u202E\u200B  ")
        assertEquals("zud1abc", clean)
    }

    @Test
    fun ltrIsolateWrapperKeepsAsciiIdentifiersOrderedInRtlText() {
        val wrapped = com.lemonz.cloudminer.core.isolateLtrDisplay("zud1abc…xyz")
        assertEquals("\u2066zud1abc…xyz\u2069", wrapped)
        // Input sanitizers strip isolates from untrusted text; the display wrapper re-adds them.
        assertEquals("zud1abc…xyz", stripDangerousBidi(wrapped))
    }
}
