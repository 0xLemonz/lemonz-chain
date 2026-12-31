package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.EdgeHeaders
import com.lemonz.cloudminer.core.LoadLevel
import com.lemonz.cloudminer.core.PolicyKind
import com.lemonz.cloudminer.core.TransportBlockedException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class EdgeHeadersTest {
    @Test
    fun parsesLoadHeaderVocabulary() {
        assertEquals(LoadLevel.OK, EdgeHeaders.parse(mapOf("x-lec-load" to "ok")).level)
        assertEquals(LoadLevel.WARN, EdgeHeaders.parse(mapOf("x-lec-load" to "WARN")).level)
        assertEquals(LoadLevel.LIMIT, EdgeHeaders.parse(mapOf("X-LEC-Load" to " limit ")).level)
        assertEquals(LoadLevel.SHED, EdgeHeaders.parse(mapOf("x-lec-load" to "shed")).level)
        assertEquals(LoadLevel.SHED, EdgeHeaders.parse(mapOf("x-lec-load" to "paused")).level)
        assertEquals(LoadLevel.UNKNOWN, EdgeHeaders.parse(mapOf("x-lec-load" to "overload")).level)
        // No load header → UNKNOWN (pollingDecision treats it as base interval).
        assertEquals(LoadLevel.UNKNOWN, EdgeHeaders.parse(emptyMap()).level)
    }

    @Test
    fun parsesQuotaHeaderStrictly() {
        val q = EdgeHeaders.parseQuotaHeader("read=64;write=12;req=80;reset=1800086400")
        assertNotNull(q)
        q!!
        assertEquals(64, q.read)
        assertEquals(12, q.write)
        assertEquals(80, q.req)
        assertEquals(1_800_086_400L, q.reset)
        assertEquals(80, q.maxPct)

        // Whitespace around tokens is tolerated.
        assertNotNull(EdgeHeaders.parseQuotaHeader(" read = 65 ; write=0 ; req=100 ; reset=1 "))

        // Malformed / out-of-range → null (never guessed).
        assertNull(EdgeHeaders.parseQuotaHeader(null))
        assertNull(EdgeHeaders.parseQuotaHeader(""))
        assertNull(EdgeHeaders.parseQuotaHeader("read=65;write=10;req=5")) // missing reset
        assertNull(EdgeHeaders.parseQuotaHeader("read=101;write=10;req=5;reset=1"))
        assertNull(EdgeHeaders.parseQuotaHeader("read=-1;write=10;req=5;reset=1"))
        assertNull(EdgeHeaders.parseQuotaHeader("read=6x;write=10;req=5;reset=1"))
        assertNull(EdgeHeaders.parseQuotaHeader("read=65;write=10;req=5;reset=abc"))
    }

    @Test
    fun derivesLevelFromQuotaWithLockedThresholds() {
        // ok < 65 · warn >= 65 · limit >= 85
        assertEquals(LoadLevel.OK, EdgeHeaders.deriveLevelFromQuota(com.lemonz.cloudminer.core.LoadQuota(64, 10, 10, 1)))
        assertEquals(LoadLevel.WARN, EdgeHeaders.deriveLevelFromQuota(com.lemonz.cloudminer.core.LoadQuota(65, 10, 10, 1)))
        assertEquals(LoadLevel.WARN, EdgeHeaders.deriveLevelFromQuota(com.lemonz.cloudminer.core.LoadQuota(10, 84, 10, 1)))
        assertEquals(LoadLevel.LIMIT, EdgeHeaders.deriveLevelFromQuota(com.lemonz.cloudminer.core.LoadQuota(10, 10, 85, 1)))
        assertNull(EdgeHeaders.deriveLevelFromQuota(null))

        // Quota-only response derives the level.
        val info = EdgeHeaders.parse(mapOf("x-lec-quota" to "read=70;write=5;req=5;reset=99"))
        assertEquals(LoadLevel.WARN, info.level)
        assertEquals(70, info.quota!!.read)
    }

    @Test
    fun failoverUrlMustBeStrictHttpsOrigin() {
        val ok = EdgeHeaders.parse(mapOf("x-lec-load" to "limit", "x-lec-failover" to "https://gw2.pool.lemonz.example"))
        assertEquals("https://gw2.pool.lemonz.example", ok.failoverUrl)
        assertFalse(ok.failoverRejected)

        // Accepts an origin with a trailing slash and normalises to the origin.
        val slash = EdgeHeaders.parse(mapOf("x-lec-failover" to "https://gw2.pool.lemonz.example/"))
        assertEquals("https://gw2.pool.lemonz.example", slash.failoverUrl)

        val badValues = listOf(
            "http://gw2.pool.lemonz.example",
            "https://gw2.pool.lemonz.example/api",
            "https://gw2.pool.lemonz.example?x=1",
            "https://gw2.pool.lemonz.example#frag",
            "https://user:pass@gw2.pool.lemonz.example",
            "not a url",
        )
        for (v in badValues) {
            val info = EdgeHeaders.parse(mapOf("x-lec-failover" to v))
            assertNull("should reject $v", info.failoverUrl)
            assertTrue("should mark rejected $v", info.failoverRejected)
        }
        assertTrue(EdgeHeaders.isHttpsOrigin("https://node.example:8443"))
        assertTrue(EdgeHeaders.isHttpsOrigin("https://node.example/"))
        assertFalse(EdgeHeaders.isHttpsOrigin("https://node.example/path"))
    }

    @Test
    fun telemetryExtractsNodeGenesisCacheAndRetryAfter() {
        val info = EdgeHeaders.parse(
            mapOf(
                "x-lec-load" to "warn",
                "x-lec-quota" to "read=70;write=12;req=30;reset=1800086400",
                "x-lec-node" to " gw-1 ",
                "x-lec-genesis" to "abc123",
                "x-lec-cache" to "HIT",
                "retry-after" to "42",
            ),
        )
        assertEquals("gw-1", info.nodeId)
        assertEquals("abc123", info.genesis)
        assertEquals("HIT", info.cache)
        assertEquals(42L, EdgeHeaders.retryAfterFrom(mapOf("Retry-After" to "42")))
        // HTTP-date form (nowMs = 0 → positive seconds).
        val dateSecs = EdgeHeaders.retryAfterFrom(mapOf("retry-after" to "Wed, 21 Oct 2015 07:28:00 GMT"), 0L)
        assertEquals(1_445_412_480L, dateSecs)
        assertNull(EdgeHeaders.parseRetryAfter("soon"))
        assertNull(EdgeHeaders.parseRetryAfter(null))
    }

    @Test
    fun warnBacksOffTwoTimesWith20PercentJitter() {
        // rand=0 → 0.8x of 2×base; rand=0.5 → 1.0x; rand=1 → 1.2x
        val lo = EdgeHeaders.computeLoadPolicy("warn", 10_000L) { 0.0 }
        assertEquals(PolicyKind.BACKOFF, lo.kind)
        assertEquals(2, lo.multiplier)
        assertEquals(16_000L, lo.delayMs)
        assertEquals(0.8, lo.jitter!!, 1e-9)

        val mid = EdgeHeaders.computeLoadPolicy("warn", 10_000L) { 0.5 }
        assertEquals(20_000L, mid.delayMs)

        val hi = EdgeHeaders.computeLoadPolicy("warn", 10_000L) { 1.0 }
        assertEquals(24_000L, hi.delayMs)
        assertEquals(1.2, hi.jitter!!, 1e-9)

        // Out-of-range random is clamped.
        assertEquals(16_000L, EdgeHeaders.computeLoadPolicy("warn", 10_000L) { -5.0 }.delayMs)
        assertEquals(24_000L, EdgeHeaders.computeLoadPolicy("warn", 10_000L) { 5.0 }.delayMs)
    }

    @Test
    fun okProceedsAndLimitShedUnknownFailover() {
        assertEquals(PolicyKind.PROCEED, EdgeHeaders.computeLoadPolicy("ok", 10_000L).kind)
        assertEquals(PolicyKind.PROCEED, EdgeHeaders.computeLoadPolicy(null, 10_000L).kind)
        assertEquals(PolicyKind.PROCEED, EdgeHeaders.computeLoadPolicy("", 10_000L).kind)
        for (v in listOf("limit", "shed", "paused")) {
            val d = EdgeHeaders.computeLoadPolicy(v, 10_000L)
            assertEquals(PolicyKind.FAILOVER, d.kind)
            assertEquals(0, d.multiplier)
            assertEquals(0L, d.delayMs)
        }
        // Unknown value is fail-closed failover (never treated as ok).
        val unk = EdgeHeaders.computeLoadPolicy("degraded", 10_000L)
        assertEquals(PolicyKind.FAILOVER, unk.kind)
        assertTrue(unk.reason.contains("fail-closed"))
    }

    @Test
    fun pollingDecisionMatchesPolicy() {
        val okInfo = EdgeHeaders.parse(mapOf("x-lec-load" to "ok"))
        val dOk = EdgeHeaders.pollingDecision(okInfo, 10_000L)
        assertFalse(dOk.stop)
        assertEquals(10_000L, dOk.delayMs)

        // No headers at all → base interval (unknown means "server sent no load headers").
        val dAbsent = EdgeHeaders.pollingDecision(null, 10_000L)
        assertFalse(dAbsent.stop)
        assertEquals(10_000L, dAbsent.delayMs)

        val warnInfo = EdgeHeaders.parse(mapOf("x-lec-load" to "warn"))
        val dWarn = EdgeHeaders.pollingDecision(warnInfo, 10_000L) { 0.0 }
        assertFalse(dWarn.stop)
        assertEquals(16_000L, dWarn.delayMs)

        val limitInfo = EdgeHeaders.parse(
            mapOf("x-lec-load" to "limit", "x-lec-failover" to "https://gw2.pool.lemonz.example"),
        )
        val dLim = EdgeHeaders.pollingDecision(limitInfo, 10_000L)
        assertTrue(dLim.stop)
        assertEquals(0L, dLim.delayMs)
        assertTrue(dLim.reason.contains("https://gw2.pool.lemonz.example"))

        val shedInfo = EdgeHeaders.parse(mapOf("x-lec-load" to "shed"))
        assertTrue(EdgeHeaders.pollingDecision(shedInfo, 10_000L).stop)
    }

    @Test
    fun apiPathGuardRejectsHostAndSecretPaths() {
        EdgeHeaders.assertSafeApiPath("/v1/pool/status")
        EdgeHeaders.assertSafeApiPath("/v1/pool/lease")
        val bad = listOf("v1/pool/status", "//evil.example/v1", "/v1/pool\\status", "/v1/seed", "/v1/pool/viewkey", "/v1/a b")
        for (p in bad) {
            try {
                EdgeHeaders.assertSafeApiPath(p)
                throw AssertionError("expected E-0404 for $p")
            } catch (e: TransportBlockedException) {
                assertEquals("E-0404", e.code)
            }
        }
    }

    @Test
    fun parsesOptionalSoloQuotaField() {
        val q = EdgeHeaders.parseQuotaHeader("read=10;write=20;req=30;solo=45;reset=1800086400")
        assertNotNull(q)
        assertEquals(45, q!!.soloPct)
        assertEquals(30, q.maxPct)
        assertNull(EdgeHeaders.parseQuotaHeader("read=10;write=20;req=30;reset=1800086400")!!.soloPct)
    }
}
