package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.ConfigSignatureVerifier
import com.lemonz.cloudminer.core.DeviceSigner
import com.lemonz.cloudminer.core.DualPinningClient
import com.lemonz.cloudminer.core.HttpResponse
import com.lemonz.cloudminer.core.HttpTransport
import com.lemonz.cloudminer.core.InMemoryConfigStore
import com.lemonz.cloudminer.core.LeaseStateMachine
import com.lemonz.cloudminer.core.LoadLevel
import com.lemonz.cloudminer.core.PinCheck
import com.lemonz.cloudminer.core.PoolApiClient
import com.lemonz.cloudminer.core.ShieldedAddressValidator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PoolApiClientTest {
    private val now = 1_800_000_000L

    private fun manifestJson(
        seq: Long = 7,
        gateways: List<String> = listOf("https://gw1.pool.lemonz.example"),
        relays: List<String> = listOf("https://relay1.pool.lemonz.example"),
    ): String {
        val pins = listOf(
            Triple(7L, "a".repeat(64), longArrayOf(now - 3_600, now + 30 * 86_400)),
            Triple(8L, "b".repeat(64), longArrayOf(now + 14 * 86_400, now + 60 * 86_400)),
        ).joinToString(",") { (epoch, spki, w) ->
            "{\"epoch\":$epoch,\"spki_sha256\":\"$spki\",\"not_before\":${w[0]},\"not_after\":${w[1]}}"
        }
        val hpkeHex = "ab".repeat(32)
        val hpke = listOf(1 to now + 20 * 86_400, 2 to now + 50 * 86_400).joinToString(",") { (id, na) ->
            "{\"config_id\":$id,\"hpke_key_hex\":\"$hpkeHex\",\"not_after\":$na}"
        }
        val q = "\""
        val sig = "11".repeat(64)
        val gwJson = gateways.joinToString(",") { q + it + q }
        val relayJson = relays.joinToString(",") { q + it + q }
        return "{\"config_sequence\":$seq,\"valid_until\":${now + 7 * 86_400}," +
            "\"min_app_version\":\"1.0.0\",\"network\":\"devnet\",\"root_key_id\":\"root-1\"," +
            "\"tls_spki_pins\":[$pins],\"ohttp_hpke_configs\":[$hpke]," +
            "\"gateway_urls\":[$gwJson]," +
            "\"relay_urls\":[$relayJson]," +
            "\"signature\":\"$sig\"}"
    }

    private val statusJson = "{\"ok\":true,\"result\":{\"network\":\"devnet\",\"height\":3,\"epoch\":0," +
        "\"pool_fee_bps\":200,\"min_payout_lem\":5000000,\"pool_hps\":100,\"active_leases\":0," +
        "\"workers_total\":1,\"workers_busy\":0,\"accepted_shares_total\":0,\"rejected_shares_total\":0," +
        "\"blocks_found\":0,\"share_verify_avg_micros\":1,\"accrued_lem\":0,\"paid_lem\":0," +
        "\"pending_payout_lem\":0,\"finalized_lem\":0,\"unfinalized_lem\":0,\"now\":$now}}"

    private class ScriptedTransport(
        private val manifest: String,
        private val responder: (method: String, url: String) -> HttpResponse,
    ) : HttpTransport {
        val calls = mutableListOf<Pair<String, String>>()
        override fun execute(
            method: String,
            url: String,
            headers: Map<String, String>,
            body: ByteArray?,
            allowedSpkiPinsHex: Set<String>,
        ): HttpResponse {
            calls.add(method to url)
            if (url.endsWith("/v1/pool/pins")) {
                return HttpResponse(200, mapOf("cache-control" to "no-store"), manifest.toByteArray())
            }
            return responder(method, url)
        }
    }

    private class FakeSigner : DeviceSigner {
        override val schemeName: String = "ecdsa-p256"
        override val schemeByte: Int = 2
        override fun publicKey(): ByteArray = ByteArray(65) { i -> if (i == 0) 0x04 else 0x04 }
        override fun signDigest(digest: ByteArray): ByteArray = ByteArray(64) { 0x11 }
    }

    private fun api(
        transport: ScriptedTransport,
        clock: () -> Long = { now },
    ): PoolApiClient {
        val client = DualPinningClient(
            rootPublicKey = ByteArray(32) { 0x4C },
            verifier = ConfigSignatureVerifier { _, _, _ -> true },
            transport = transport,
            store = InMemoryConfigStore(),
            clock = clock,
            bootstrapPinsHex = setOf("a".repeat(64)),
            bootstrapGatewayUrl = "https://gw1.pool.lemonz.example",
        )
        return PoolApiClient(client, FakeSigner(), ShieldedAddressValidator.LecNetwork.DEVNET, clock)
    }

    @Test
    fun parsesEdgeTelemetryFromSignedStatusResponse() {
        val transport = ScriptedTransport(manifestJson()) { _, _ ->
            HttpResponse(
                200,
                mapOf(
                    "cache-control" to "no-store",
                    "x-lec-load" to "warn",
                    "x-lec-quota" to "read=70;write=12;req=30;reset=1800086400",
                    "x-lec-node" to "gw-1",
                    "x-lec-genesis" to "abc123",
                    "x-lec-cache" to "MISS",
                    "retry-after" to "5",
                ),
                statusJson.toByteArray(),
            )
        }
        val api = api(transport)
        assertTrue(api.refreshPins() is PinCheck.Usable)
        val res = api.status()
        assertTrue(res is com.lemonz.cloudminer.core.ApiResult.Ok)
        val edge = api.lastEdge
        assertNotNull(edge)
        edge!!
        assertEquals(LoadLevel.WARN, edge.level)
        assertEquals(70, edge.quota!!.read)
        assertEquals(12, edge.quota!!.write)
        assertEquals(30, edge.quota!!.req)
        assertEquals(1_800_086_400L, edge.quota!!.reset)
        assertEquals("gw-1", edge.nodeId)
        assertEquals("abc123", edge.genesis)
        assertEquals("MISS", edge.cache)
        assertEquals(5L, api.lastRetryAfterSec)
        // warn → 2× base with ±20% jitter.
        val d0 = api.edgePollingDecision(10_000L) { 0.0 }
        assertFalse(d0.stop)
        assertEquals(16_000L, d0.delayMs)
        val d1 = api.edgePollingDecision(10_000L) { 1.0 }
        assertEquals(24_000L, d1.delayMs)
    }

    @Test
    fun limitShedStopsPollingAndFailsOverOnlyToSignedGateway() {
        val transport = ScriptedTransport(
            manifestJson(
                gateways = listOf("https://gw1.pool.lemonz.example", "https://gw2.pool.lemonz.example"),
            ),
        ) { _, _ ->
            HttpResponse(
                200,
                mapOf(
                    "x-lec-load" to "limit",
                    "x-lec-quota" to "read=86;write=10;req=10;reset=1800086400",
                    "x-lec-failover" to "https://gw2.pool.lemonz.example",
                ),
                statusJson.toByteArray(),
            )
        }
        val api = api(transport)
        assertTrue(api.refreshPins() is PinCheck.Usable)
        assertTrue(api.status() is com.lemonz.cloudminer.core.ApiResult.Ok)
        assertEquals(LoadLevel.LIMIT, api.lastEdge!!.level)
        assertEquals("https://gw2.pool.lemonz.example", api.lastEdge!!.failoverUrl)
        val decision = api.edgePollingDecision(10_000L) { 0.0 }
        assertTrue(decision.stop)
        assertEquals(0L, decision.delayMs)
        assertTrue(decision.reason.contains("gw2.pool.lemonz.example"))

        // The next request is routed to the advertised failover gateway because it is in
        // the signed manifest's gateway list.
        api.status()
        assertEquals("https://gw2.pool.lemonz.example/v1/pool/status", transport.calls.last().second)

        // Unsigned failover origin is never used.
        val t2 = ScriptedTransport(manifestJson(gateways = listOf("https://gw1.pool.lemonz.example"))) { _, _ ->
            HttpResponse(
                200,
                mapOf(
                    "x-lec-load" to "shed",
                    "x-lec-failover" to "https://evil.example",
                ),
                statusJson.toByteArray(),
            )
        }
        val api2 = api(t2)
        assertTrue(api2.refreshPins() is PinCheck.Usable)
        api2.status()
        api2.status()
        assertEquals("https://gw1.pool.lemonz.example/v1/pool/status", t2.calls.last().second)
    }

    @Test
    fun invalidFailoverHeaderIsRejectedAndNotStored() {
        val transport = ScriptedTransport(manifestJson()) { _, _ ->
            HttpResponse(
                200,
                mapOf("x-lec-load" to "limit", "x-lec-failover" to "https://evil.example/path?x=1"),
                statusJson.toByteArray(),
            )
        }
        val api = api(transport)
        assertTrue(api.refreshPins() is PinCheck.Usable)
        api.status()
        assertNull(api.lastEdge!!.failoverUrl)
        assertTrue(api.lastEdge!!.failoverRejected)
    }

    @Test
    fun genesisAndPvkIdentityArePinnedAndMismatchBlocks() {
        var genesis = "genesis-aaa"
        var pvk = "pvk-bbb"
        val transport = ScriptedTransport(manifestJson()) { _, _ ->
            val body = "{\"ok\":true,\"result\":{\"network\":\"devnet\",\"height\":3,\"epoch\":0," +
                "\"pool_fee_bps\":200,\"min_payout_lem\":5000000,\"pool_hps\":100,\"active_leases\":0," +
                "\"workers_total\":1,\"workers_busy\":0,\"accepted_shares_total\":0,\"rejected_shares_total\":0," +
                "\"blocks_found\":0,\"share_verify_avg_micros\":1,\"accrued_lem\":0,\"paid_lem\":0," +
                "\"pending_payout_lem\":0,\"finalized_lem\":0,\"unfinalized_lem\":0,\"now\":$now," +
                "\"genesis_hash\":\"$genesis\",\"pvk_sha256\":\"$pvk\"}}"
            HttpResponse(
                200,
                mapOf("x-lec-load" to "ok", "x-lec-genesis" to genesis),
                body.toByteArray(),
            )
        }
        val api = api(transport)
        assertTrue(api.refreshPins() is PinCheck.Usable)
        val first = api.status()
        assertTrue(first is com.lemonz.cloudminer.core.ApiResult.Ok)
        assertEquals("genesis-aaa", api.pinnedGenesis)
        assertEquals("pvk-bbb", api.pinnedPvkSha256)
        assertNull(api.identityMismatch)

        // Same identity keeps working.
        assertTrue(api.status() is com.lemonz.cloudminer.core.ApiResult.Ok)

        // Genesis change in the header → fail-closed E-1109.
        genesis = "genesis-evil"
        val r1 = api.status()
        assertTrue(r1 is com.lemonz.cloudminer.core.ApiResult.Blocked && r1.code == "E-1109")
        assertTrue(api.identityMismatch!!.contains("GENESIS_PIN_MISMATCH"))

        // PVK change → fail-closed E-1109.
        val transport2 = ScriptedTransport(manifestJson()) { _, _ ->
            val body = "{\"ok\":true,\"result\":{\"network\":\"devnet\",\"height\":3,\"epoch\":0," +
                "\"pool_fee_bps\":200,\"min_payout_lem\":5000000,\"pool_hps\":100,\"active_leases\":0," +
                "\"workers_total\":1,\"workers_busy\":0,\"accepted_shares_total\":0,\"rejected_shares_total\":0," +
                "\"blocks_found\":0,\"share_verify_avg_micros\":1,\"accrued_lem\":0,\"paid_lem\":0," +
                "\"pending_payout_lem\":0,\"finalized_lem\":0,\"unfinalized_lem\":0,\"now\":$now," +
                "\"pvk_sha256\":\"$pvk\"}}"
            HttpResponse(200, mapOf("x-lec-load" to "ok"), body.toByteArray())
        }
        val api2 = api(transport2)
        assertTrue(api2.refreshPins() is PinCheck.Usable)
        assertTrue(api2.status() is com.lemonz.cloudminer.core.ApiResult.Ok)
        pvk = "pvk-evil"
        val r2 = api2.status()
        assertTrue(r2 is com.lemonz.cloudminer.core.ApiResult.Blocked && r2.code == "E-1109")
        assertTrue(api2.identityMismatch!!.contains("PVK_PIN_MISMATCH"))
    }

    @Test
    fun bootstrapFetchRequiresBootstrapPinsAndHttpsUrl() {
        val transport = ScriptedTransport(manifestJson()) { _, _ ->
            HttpResponse(200, emptyMap(), statusJson.toByteArray())
        }
        val noPins = PoolApiClient(
            DualPinningClient(
                rootPublicKey = ByteArray(32) { 0x4C },
                verifier = ConfigSignatureVerifier { _, _, _ -> true },
                transport = transport,
                store = InMemoryConfigStore(),
                clock = { now },
                bootstrapGatewayUrl = "https://gw1.pool.lemonz.example",
            ),
            FakeSigner(),
            ShieldedAddressValidator.LecNetwork.DEVNET,
            { now },
        )
        val r1 = noPins.refreshPins()
        assertTrue(r1 is PinCheck.Blocked && r1.code == "E-0510")
        assertTrue(transport.calls.isEmpty())

        val httpBootstrap = PoolApiClient(
            DualPinningClient(
                rootPublicKey = ByteArray(32) { 0x4C },
                verifier = ConfigSignatureVerifier { _, _, _ -> true },
                transport = transport,
                store = InMemoryConfigStore(),
                clock = { now },
                bootstrapPinsHex = setOf("a".repeat(64)),
                bootstrapGatewayUrl = "http://gw1.pool.lemonz.example",
            ),
            FakeSigner(),
            ShieldedAddressValidator.LecNetwork.DEVNET,
            { now },
        )
        val r2 = httpBootstrap.refreshPins()
        assertTrue(r2 is PinCheck.Blocked && r2.code == "E-0510")
        assertTrue(transport.calls.isEmpty())
    }

    @Test
    fun ohttpConfigListEncodesRfc9458WireFormatWithPinnedKeyId() {
        // Build a config with a 32-byte X25519 key and two active HPKE configs (current=1, next=2).
        val cfg = com.lemonz.cloudminer.core.PinnedConfig.parse(manifestJson())
        val hex = com.lemonz.cloudminer.core.MobileFfiConfig.encodedListHex(cfg, now)
        assertTrue(hex.isNotEmpty())
        val bytes = Hex.decode(hex)
        // First list item length (u16 BE) = 41 bytes: key_id(1)+kem(2)+pk(32)+len(2)+suite(4).
        assertEquals(0, bytes[0].toInt() and 0xFF)
        assertEquals(41, bytes[1].toInt() and 0xFF)
        // key_id pinned to the current manifest HPKE config (config 1, expiring soonest).
        assertEquals(1, bytes[2].toInt() and 0xFF)
        // kem_id = X25519-HKDF-SHA256 (0x0020).
        assertEquals(0x00, bytes[3].toInt() and 0xFF)
        assertEquals(0x20, bytes[4].toInt() and 0xFF)
        // public key = 32 bytes of 0xab.
        for (i in 0 until 32) assertEquals(0xab, bytes[5 + i].toInt() and 0xFF)
        // symmetric suites length = 4; kdf = 0x0001, aead = 0x0003 (ChaCha20Poly1305).
        assertEquals(0, bytes[37].toInt() and 0xFF)
        assertEquals(4, bytes[38].toInt() and 0xFF)
        assertEquals(0x00, bytes[39].toInt() and 0xFF)
        assertEquals(0x01, bytes[40].toInt() and 0xFF)
        assertEquals(0x00, bytes[41].toInt() and 0xFF)
        assertEquals(0x03, bytes[42].toInt() and 0xFF)
        // Second item = next config (key_id 2); total list = 2 × 43 = 86 bytes.
        assertEquals(86, bytes.size)
        assertEquals(2, bytes[45].toInt() and 0xFF)

        // A config whose key is not 32 bytes yields empty (fail-closed).
        val short = manifestJson().replace("ab".repeat(32), "ab".repeat(20))
        val cfgShort = com.lemonz.cloudminer.core.PinnedConfig.parse(short)
        assertEquals("", com.lemonz.cloudminer.core.MobileFfiConfig.encodedListHex(cfgShort, now))
    }

    @Test
    fun leaseStateMachineRemainsAlignedWithEdgeBlocking() {
        // Sanity: state machine still enters/leaves BLOCKED_TRANSPORT fail-closed.
        val m = LeaseStateMachine()
        m.transition(com.lemonz.cloudminer.core.LeaseEvent.BeginAuth)
        m.transition(com.lemonz.cloudminer.core.LeaseEvent.AuthSucceeded)
        assertEquals(com.lemonz.cloudminer.core.LeaseState.READY, m.state)
        m.transition(com.lemonz.cloudminer.core.LeaseEvent.TransportBlocked)
        assertEquals(com.lemonz.cloudminer.core.LeaseState.BLOCKED_TRANSPORT, m.state)
        m.transition(com.lemonz.cloudminer.core.LeaseEvent.TransportRestored)
        assertEquals(com.lemonz.cloudminer.core.LeaseState.READY, m.state)
    }
}
