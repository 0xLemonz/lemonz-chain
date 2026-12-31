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

    @Test
    fun scrubsBearerAndAuthorizationHeaders() {
        val raw = "Authorization: Bearer cf_superSecret_value_1234567890"
        val s = LogScrubber.scrub(raw)
        assertFalse(s.contains("cf_superSecret_value_1234567890"))
        assertTrue(s.contains("[REDACTED]"))
        assertTrue(s.contains("Authorization"))
    }

    @Test
    fun scrubsSupabaseAndCloudflareTokens() {
        val raw = "pat=sbp_fc_ABCDEF1234567890 legacy=sbp_LEGACY1234567890 key=cf_ABCDEF123456"
        val s = LogScrubber.scrub(raw)
        assertFalse(s.contains("sbp_fc_ABCDEF1234567890"))
        assertFalse(s.contains("sbp_LEGACY1234567890"))
        assertFalse(s.contains("cf_ABCDEF123456"))
    }

    @Test
    fun scrubsDeploySecretPairs() {
        val raw = "NODE_KEY: deadbeefcafebabe MINER_SECRET_SEED=cafebabe123456 SUPABASE_SERVICE_ROLE_KEY=very-secret-role-key"
        val s = LogScrubber.scrub(raw)
        assertFalse(s.contains("deadbeefcafebabe"))
        assertFalse(s.contains("cafebabe123456"))
        assertFalse(s.contains("very-secret-role-key"))
        assertTrue(s.contains("redacted"))
    }
}
