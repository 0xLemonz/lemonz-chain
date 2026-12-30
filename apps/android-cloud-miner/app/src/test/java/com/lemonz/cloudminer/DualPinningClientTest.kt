package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.ConfigSignatureVerifier
import com.lemonz.cloudminer.core.DualPinningClient
import com.lemonz.cloudminer.core.HttpResponse
import com.lemonz.cloudminer.core.HttpTransport
import com.lemonz.cloudminer.core.InMemoryConfigStore
import com.lemonz.cloudminer.core.MobileFfi
import com.lemonz.cloudminer.core.PinCheck
import com.lemonz.cloudminer.core.PinPolicy
import com.lemonz.cloudminer.core.PinRotationGate
import com.lemonz.cloudminer.core.PinnedConfig
import com.lemonz.cloudminer.core.TransportBlockedException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class DualPinningClientTest {
    private val rootPub = ByteArray(32) { 0x4C }
    private val now = 1_800_000_000L

    private class FakeTransport : HttpTransport {
        val calls = mutableListOf<Triple<String, String, Set<String>>>()
        var response: HttpResponse = HttpResponse(200, mapOf("cache-control" to "no-store"), "{\"ok\":true}".toByteArray())

        override fun execute(
            method: String,
            url: String,
            headers: Map<String, String>,
            body: ByteArray?,
            allowedSpkiPinsHex: Set<String>,
        ): HttpResponse {
            calls.add(Triple(method, url, allowedSpkiPinsHex))
            return response
        }
    }

    private fun manifestJson(
        seq: Long = 7,
        validUntil: Long = now + 7 * 86_400,
        pins: List<Triple<Long, String, LongArray>> = listOf(
            Triple(7L, "a".repeat(64), longArrayOf(now - 3_600, now + 30 * 86_400)),
            Triple(8L, "b".repeat(64), longArrayOf(now + 14 * 86_400, now + 60 * 86_400)),
        ),
        hpke: List<Pair<Int, Long>> = listOf(1 to now + 20 * 86_400, 2 to now + 50 * 86_400),
        signatureHex: String = "11".repeat(64),
    ): String {
        val pinJson = pins.joinToString(",") { (epoch, spki, w) ->
            "{\"epoch\":$epoch,\"spki_sha256\":\"$spki\",\"not_before\":${w[0]},\"not_after\":${w[1]}}"
        }
        val hpkeJson = hpke.joinToString(",") { (id, notAfter) ->
            "{\"config_id\":$id,\"hpke_key_hex\":\"${"ab".repeat(40)}\",\"not_after\":$notAfter}"
        }
        return "{\"config_sequence\":$seq,\"valid_until\":$validUntil," +
            "\"min_app_version\":\"1.0.0\",\"network\":\"devnet\",\"root_key_id\":\"root-1\"," +
            "\"tls_spki_pins\":[$pinJson],\"ohttp_hpke_configs\":[$hpkeJson]," +
            "\"gateway_urls\":[\"https://gw1.pool.lemonz.example\"]," +
            "\"relay_urls\":[\"https://relay1.pool.lemonz.example\"]," +
            "\"signature\":\"$signatureHex\"}"
    }

    private fun client(
        transport: FakeTransport = FakeTransport(),
        verify: Boolean = true,
        clock: () -> Long = { now },
        store: InMemoryConfigStore = InMemoryConfigStore(),
    ): Pair<DualPinningClient, FakeTransport> {
        val verifier = ConfigSignatureVerifier { _, _, _ -> verify }
        return DualPinningClient(rootPub, verifier, transport, store, clock) to transport
    }

    @Test
    fun failClosedWithoutConfig() {
        val (c, t) = client()
        try {
            c.request("GET", "/v1/pool/status")
            fail("expected TransportBlockedException")
        } catch (e: TransportBlockedException) {
            assertEquals("E-0510", e.code)
        }
        assertTrue(t.calls.isEmpty())
        assertTrue(c.check() is PinCheck.Blocked)
    }

    @Test
    fun installManifestVerifiesAndRejectsRollback() {
        val (c, t) = client()
        val ok = c.installManifest(manifestJson(seq = 7))
        assertTrue(ok is PinCheck.Usable)
        assertEquals(7L, c.configSequence())
        // Request uses the current epoch pin set.
        val resp = c.request("GET", "/v1/pool/status")
        assertEquals(200, resp.status)
        assertEquals(1, t.calls.size)
        assertEquals("https://gw1.pool.lemonz.example/v1/pool/status", t.calls[0].second)
        assertEquals(setOf("a".repeat(64)), t.calls[0].third)
        // Same or older sequence is a rollback → blocked, config untouched.
        val rb = c.installManifest(manifestJson(seq = 7))
        assertTrue(rb is PinCheck.Blocked && rb.code == "E-0510")
        val rb2 = c.installManifest(manifestJson(seq = 6))
        assertTrue(rb2 is PinCheck.Blocked && rb2.code == "E-0510")
        assertEquals(7L, c.configSequence())
        // Sequence 8 installs.
        assertTrue(c.installManifest(manifestJson(seq = 8)) is PinCheck.Usable)
        assertEquals(8L, c.configSequence())
    }

    @Test
    fun badSignatureAndExpiredConfigBlockTransport() {
        val (cBad, tBad) = client(verify = false)
        val r = cBad.installManifest(manifestJson())
        assertTrue(r is PinCheck.Blocked && r.code == "E-0510")
        assertTrue(tBad.calls.isEmpty())

        var current = now
        val (cExp, tExp) = client(clock = { current })
        assertTrue(cExp.installManifest(manifestJson(validUntil = now + 100)) is PinCheck.Usable)
        current = now + 100 // valid_until passed
        val check = cExp.check()
        assertTrue(check is PinCheck.Blocked && check.code == "E-0811")
        try {
            cExp.request("GET", "/v1/pool/status")
            fail("expected blocked")
        } catch (e: TransportBlockedException) {
            assertEquals("E-0811", e.code)
        }
        assertTrue(tExp.calls.isEmpty())
    }

    @Test
    fun dualPinAndOverlapInvariants() {
        val singlePin = listOf(
            Triple(7L, "a".repeat(64), longArrayOf(now - 3_600, now + 30 * 86_400)),
        )
        val (c1, _) = client()
        val r1 = c1.installManifest(manifestJson(pins = singlePin))
        assertTrue(r1 is PinCheck.Blocked && r1.code == "E-0510")

        val shortOverlap = listOf(
            Triple(7L, "a".repeat(64), longArrayOf(now - 3_600, now + 10 * 86_400)),
            Triple(8L, "b".repeat(64), longArrayOf(now + 9 * 86_400, now + 40 * 86_400)), // 1-day overlap
        )
        val (c2, _) = client()
        val r2 = c2.installManifest(manifestJson(pins = shortOverlap))
        assertTrue(r2 is PinCheck.Blocked && r2.code == "E-0510")

        val singleHpke = listOf(1 to now + 20 * 86_400)
        val (c3, _) = client()
        val r3 = c3.installManifest(manifestJson(hpke = singleHpke))
        assertTrue(r3 is PinCheck.Blocked && r3.code == "E-0510")

        // No active pin at evaluation time → E-0811.
        var current = now + 100 * 86_400
        val (c4, _) = client(clock = { current })
        assertTrue(c4.installManifest(manifestJson(validUntil = now + 200 * 86_400)) is PinCheck.Usable)
        val check = c4.check()
        assertTrue(check is PinCheck.Blocked && check.code == "E-0811")
    }

    @Test
    fun rotationCooldownIs24Hours() {
        var current = now
        val transport = FakeTransport()
        val verifier = ConfigSignatureVerifier { _, _, _ -> true }
        val client = DualPinningClient(rootPub, verifier, transport, InMemoryConfigStore(), { current })

        // Manifest where epoch 8 already "starts" (overlap) but the client gates it with 24 h cooldown.
        val json = manifestJson(
            pins = listOf(
                Triple(7L, "a".repeat(64), longArrayOf(now - 3_600, now + 30 * 86_400)),
                Triple(8L, "b".repeat(64), longArrayOf(now - 10, now + 60 * 86_400)),
            ),
        )
        assertTrue(client.installManifest(json) is PinCheck.Usable)
        // Before cooldown: only epoch-7 pin is usable.
        assertEquals(setOf("a".repeat(64)), client.activePins())
        val effectiveAt = client.scheduleNextPin(8L)
        assertEquals(now + 86_400, effectiveAt)
        // One second before the 24 h cooldown ends → still only the current pin.
        current = now + 86_399
        assertEquals(setOf("a".repeat(64)), client.activePins())
        assertTrue(client.rotationGate().isInCooldown(current))
        // At 24 h the next-epoch pin enters the usable set.
        current = now + 86_400
        assertEquals(setOf("a".repeat(64), "b".repeat(64)), client.activePins())
        assertFalse(client.rotationGate().isInCooldown(current))
        // Both pins were signed (manifest) — nothing else can ever enter the set.
        client.request("GET", "/v1/pool/health")
        assertEquals(setOf("a".repeat(64), "b".repeat(64)), transport.calls.last().third)
    }

    @Test
    fun ohttpPathFailsClosedWithoutNativeFfi() {
        val (c, t) = client()
        assertTrue(c.installManifest(manifestJson()) is PinCheck.Usable)
        assertFalse(MobileFfi.isAvailable())
        try {
            c.ohttpRequest("GET", "/v1/pool/health")
            fail("expected TransportBlockedException (no native FFI on JVM)")
        } catch (e: TransportBlockedException) {
            assertEquals("E-0202", e.code)
        }
        assertTrue(t.calls.isEmpty())
    }

    @Test
    fun gateAndPolicySurfaceBasics() {
        val gate = PinRotationGate(86_400L)
        val cfg = PinnedConfig.parse(manifestJson())
        assertNotNull(cfg.currentPin(now))
        assertNotNull(cfg.nextPin(now))
        assertEquals(1, cfg.activeHpke(now)?.configId)
        assertEquals(2, cfg.activePins(now).size)
        val check = PinPolicy.evaluate(cfg, rootPub, 0, now, ConfigSignatureVerifier { _, _, _ -> true })
        assertTrue(check is PinCheck.Usable)
        assertEquals(86_400L + now, gate.schedule(8, now))
        assertTrue(gate.isInCooldown(now + 100))
        assertFalse(gate.isInCooldown(now + 86_400))
    }
}
