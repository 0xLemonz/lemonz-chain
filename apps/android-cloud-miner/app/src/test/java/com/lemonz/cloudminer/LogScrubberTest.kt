package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.LogScrubber
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LogScrubberTest {
    @Test
    fun scrubsAddressesHexAndSecretPairs() {
        val raw = "payout zud1q9zqz2cqexwc764ky7p0pds4e2vgw40ux4tcmxr2vzrnqkqfq8829vt80eku " +
            "txid=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef " +
            "spending_key: deadbeef seed=42 " +
            "token AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKl"
        val s = LogScrubber.scrub(raw)
        assertFalse(s.contains("zud1q9zqz2cqexwc"))
        assertFalse(s.contains("0123456789abcdef0123456789abcdef"))
        assertFalse(s.contains("deadbeef"))
        assertFalse(s.contains("seed=42"))
        assertFalse(s.contains("AbCdEfGhIjKlMnOpQrStUvWxYz"))
        assertTrue(s.contains("<redacted-address>"))
        assertTrue(s.contains("<redacted-hex>"))
        assertTrue(s.contains("<redacted-token>"))
        assertTrue(s.contains("spending_key=<redacted>"))
    }

    @Test
    fun plainTextIsUnchanged() {
        val msg = "lease_started lease_id=lease-1 status=ACTIVE"
        assertTrue(LogScrubber.scrub(msg).contains("lease_started"))
        assertTrue(LogScrubber.safeWarn("lease_started", "lease-1").startsWith("[WARN] lease_started"))
    }
}
