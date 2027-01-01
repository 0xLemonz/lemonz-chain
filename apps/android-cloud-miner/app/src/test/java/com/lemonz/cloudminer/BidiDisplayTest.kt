package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.boolLabel
import com.lemonz.cloudminer.core.isAsciiToken
import com.lemonz.cloudminer.core.ltrToken
import com.lemonz.cloudminer.core.registryStateLabel
import com.lemonz.cloudminer.core.maskedAddress
import com.lemonz.cloudminer.core.needsStackedValue
import com.lemonz.cloudminer.core.humanAgo
import com.lemonz.cloudminer.core.persianDigits
import com.lemonz.cloudminer.core.splitValueUnit
import com.lemonz.cloudminer.core.techValue
import com.lemonz.cloudminer.core.utcShort
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Phase 21B — pure bilingual display rules (blueprint §2.4 / §7.1). */
class BidiDisplayTest {
    @Test
    fun techValueWrapsValueAndUnitInOneLtrIsolate() {
        assertEquals("\u20660 LEC\u2069", techValue("0", "LEC"))
        assertEquals("\u206642\u2069", techValue("42"))
        assertEquals("\u206642 LEC\u2069", techValue("42", "LEC"))
    }

    @Test
    fun ellipsisStaysInsideTheIsolate() {
        assertEquals("\u206697df1faa\u2026\u2069", techValue("97df1faa", null, ellipsis = true))
        assertEquals("\u2066zu21qf\u2026\u2069", ltrToken("zu21qf", ellipsis = true))
    }

    @Test
    fun ltrTokenWrapsBareTokens() {
        assertEquals("\u2066E-0202\u2069", ltrToken("E-0202"))
    }

    @Test
    fun isAsciiTokenDetectsSinglePrintableAsciiTokensOnly() {
        assertTrue(isAsciiToken("E-0202"))
        assertTrue(isAsciiToken("zu21qf2qzyg3zyg"))
        assertTrue(isAsciiToken("https://lec-node.lec-3606.workers.dev/v1/tip"))
        assertFalse(isAsciiToken("ماینر"))
        assertFalse(isAsciiToken("می\u200Cرود"))
        assertFalse(isAsciiToken("0 LEC"))
        assertFalse(isAsciiToken(""))
    }

    @Test
    fun splitValueUnitSeparatesTrailingLatinUnit() {
        assertEquals("0" to "LEC", splitValueUnit("0 LEC"))
        assertEquals("42" to null, splitValueUnit("42"))
        assertEquals("12" to "%", splitValueUnit("12 %"))
        assertEquals("3.5" to "MB", splitValueUnit(" 3.5 MB "))
    }

    @Test
    fun maskedAddressKeepsPrefixAndSuffix() {
        val address = "zu21qf2qzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygplyffa6"
        val masked = maskedAddress(address)
        assertEquals("zu21qf\u2026ffa6", masked)
        assertEquals(6, masked.substringBefore("\u2026").length)
        assertEquals(4, masked.substringAfter("\u2026").length)
        assertEquals("zu21\u2026", maskedAddress("zu21\u2026"))
    }

    @Test
    fun maskedAddressStripsDangerousBidiButKeepsPersianZwnj() {
        assertEquals("zu21qf\u2026abcd", maskedAddress("zu21qf\u202E\u200Bmid\u202Eabcd"))
        assertTrue(maskedAddress("zu21\u200Cqf\u200Cabcd").contains("\u200C"))
    }

    @Test
    fun humanAgoUsesPersianCopyAndFallsBackToDateAfterOneDay() {
        val now = 1_800_000_000L
        assertEquals("الان", humanAgo(now, now - 30))
        assertEquals("الان", humanAgo(now, now + 10))
        assertEquals("۳ دقیقه پیش", humanAgo(now, now - 180))
        assertEquals("۲ ساعت پیش", humanAgo(now, now - 7_200))
        assertEquals(utcShort(now - 2 * 86_400L), humanAgo(now, now - 2 * 86_400L))
    }

    @Test
    fun utcShortFormatsDeterministicUtc() {
        assertEquals("1970-01-01 00:00 UTC", utcShort(0L))
        assertEquals("1970-01-02 00:00 UTC", utcShort(86_400L))
    }

    @Test
    fun stripDangerousBidiRunsBeforeIsolateAndPreservesZwnj() {
        assertEquals("\u2066ab\u2069", techValue("a\u202Eb"))
        assertEquals("\u2066ab\u2069", techValue("a\u2069\u2066b"))
        val persian = "می\u200Cرود"
        assertEquals("\u2066$persian\u2069", techValue(persian))
        assertTrue(techValue(persian).contains("\u200C"))
    }

    @Test
    fun persianDigitsConvertsOnlyAsciiDigits() {
        assertEquals("۲۰۲۷-۰۱-۰۱", persianDigits("2027-01-01"))
        assertEquals("LEC ۰", persianDigits("LEC 0"))
    }

    @Test
    fun needsStackedValueDetectsWideTechnicalTokensOnly() {
        // Wide technical tokens → stacked row (label above, full value below).
        assertTrue(needsStackedValue("https://lec-node.lec-3606.workers.dev"))
        assertTrue(needsStackedValue("https://lec-cloud-miner.lec-3606.workers.dev"))
        assertTrue(needsStackedValue("97df1faa6d092a6451970496452258d4d802ba5c3e6cbcb2b81bc81d66f46611"))
        assertTrue(needsStackedValue("lec-cloud-miner.lec-3606.workers.dev"))
        assertTrue(needsStackedValue("E-0510 hostname-aware SPKI verification failed for host"))
        // Short / spaced values keep the compact label-value row.
        assertFalse(needsStackedValue("Android Keystore · AES-256-GCM"))
        assertFalse(needsStackedValue("INTERNET + ACCESS_NETWORK_STATE"))
        assertFalse(needsStackedValue("zu21qf2qrp…5j6gkm"))
        assertFalse(needsStackedValue("2027-01-01 14:24 UTC"))
        assertFalse(needsStackedValue("7"))
        assertFalse(needsStackedValue("—"))
        assertFalse(needsStackedValue(""))
    }

    @Test
    fun registryStateLabelNeverCollapsesColdIsolateToFalse() {
        assertEquals("true", registryStateLabel(true, true))
        assertEquals("false", registryStateLabel(false, true))
        assertEquals("cold-isolate", registryStateLabel(null, false))
        assertEquals("unknown", registryStateLabel(null, true))
        assertEquals("true", boolLabel(true))
        assertEquals("false", boolLabel(false))
    }
}
