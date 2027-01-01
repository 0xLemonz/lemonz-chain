package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.CloudApiTransport
import com.lemonz.cloudminer.core.CloudBudget
import com.lemonz.cloudminer.core.CloudErrorCodes
import com.lemonz.cloudminer.core.CloudMonitor
import com.lemonz.cloudminer.core.CloudRole
import com.lemonz.cloudminer.core.DeployedPins
import com.lemonz.cloudminer.core.MonitorSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CloudMonitorTest {
    private val nodeUrl = "https://lec-node.lec-abcd.workers.dev"
    private val minerUrl = "https://lec-cloud-miner.lec-abcd.workers.dev"
    private val pins = DeployedPins(
        genesisHash = CloudTestSupport.GENESIS,
        pvkSha256 = CloudTestSupport.PVK,
        circuitVersion = 3,
        nodeId = "0123456789abcdef",
        nodeUrl = nodeUrl,
        minerUrl = minerUrl,
        bundleSha256 = "c".repeat(64),
        recordedAtMs = 1L,
    )

    private fun tipJson(height: Long = 42, finalized: Long = 41) =
        "{\"height\":$height,\"finalized_height\":$finalized,\"epoch\":2,\"hash\":\"aa\",\"qc_phase\":\"bootstrap_5_7\",\"finality_state\":\"finalized\"}"

    private fun statusJson(
        genesis: String = CloudTestSupport.GENESIS,
        pvk: String = CloudTestSupport.PVK,
        cv: Int = 3,
        ok: Boolean = true,
    ) = "{\"ok\":$ok,\"height\":42,\"finalized_height\":41,\"epoch\":2,\"qc_phase\":\"bootstrap_5_7\"," +
        "\"pq_capability\":{\"supported\":true},\"storage_backend\":\"do\",\"genesis_hash\":\"$genesis\"," +
        "\"pvk_sha256\":\"$pvk\",\"circuit_version\":$cv,\"watchdog\":{\"external_ratio\":0.12}}"

    private fun minerStatusJson(ok: Boolean = true, pinsMatch: Boolean = true) =
        "{\"ok\":$ok,\"regime\":\"cron\",\"hashes_per_invocation\":96,\"cpu_guard_ms\":6," +
            "\"pins_match\":$pinsMatch,\"peers_count\":3,\"height\":42," +
            "\"probe\":{\"node\":\"node-a\",\"load\":\"ok\",\"rtt_ms\":120}}"

    private fun monitor(
        fake: CloudTestSupport.FakeTransport,
        random: () -> Double = { 0.5 },
    ): CloudMonitor = CloudMonitor(CloudApiTransport(fake), clock = { 2_000L }, random = random)

    @Test
    fun fetchTipParsesTipAndEdgeHeadersIncludingSolo() {
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.json(
                200,
                tipJson(),
                mapOf(
                    "X-LEC-Load" to "warn",
                    "X-LEC-Quota" to "read=10;write=20;req=30;solo=5;reset=1900000000",
                    "X-LEC-Genesis" to CloudTestSupport.GENESIS,
                    "X-LEC-Node" to "node-a",
                ),
            )
        }
        val tip = monitor(fake).fetchTip(nodeUrl)
        assertEquals(200, tip.status)
        assertEquals(42L, tip.tip!!.height)
        assertEquals("bootstrap_5_7", tip.tip!!.qcPhase)
        assertEquals("warn", tip.edge.raw)
        assertEquals(5, tip.edge.quota!!.soloPct)
        assertEquals(30, tip.edge.quota!!.req)
        assertEquals(nodeUrl + "/v1/tip", fake.calls.last().url)
        assertNull(fake.calls.last().authUsed) // token-free
    }

    @Test
    fun pollOkReturnsNodeSnapshotAnd30sInterval() {
        val fake = CloudTestSupport.FakeTransport { call ->
            when {
                call.url.endsWith("/v1/tip") -> CloudTestSupport.json(200, tipJson(), mapOf("X-LEC-Load" to "ok"))
                call.url.endsWith("/v1/status") -> CloudTestSupport.json(200, statusJson())
                call.url.endsWith("/status") -> CloudTestSupport.json(200, minerStatusJson())
                else -> CloudTestSupport.json(404, "{}")
            }
        }
        val out = monitor(fake).poll(nodeUrl, minerUrl, pins, MonitorSnapshot(), paused = false, minerEnabled = true)
        val snap = out.snapshot
        assertFalse(snap.pollingStopped)
        assertEquals(30_000L, snap.pollingIntervalMs)
        assertNull(snap.errorCode)
        assertEquals(42L, snap.node!!.height)
        assertTrue(snap.node!!.pqCapability)
        assertEquals("do", snap.node!!.storageBackend)
        assertEquals(12, snap.node!!.externalRatioPct)
        assertEquals(42L, snap.tip!!.height)
        assertTrue(snap.miner!!.pinsMatch)
        assertEquals(3, snap.miner!!.peersCount)
        assertEquals("node-a", snap.miner!!.probeNode)
        assertTrue(fake.calls.all { it.authUsed == null })
    }

    @Test
    fun warnDoublesIntervalWithJitter() {
        val fake = CloudTestSupport.FakeTransport { call ->
            when {
                call.url.endsWith("/v1/tip") -> CloudTestSupport.json(200, tipJson(), mapOf("X-LEC-Load" to "warn"))
                else -> CloudTestSupport.json(200, statusJson())
            }
        }
        val out = monitor(fake, random = { 0.5 }).poll(nodeUrl, null, pins, MonitorSnapshot(), paused = false, minerEnabled = false)
        assertEquals(60_000L, out.snapshot.pollingIntervalMs)
        assertFalse(out.snapshot.pollingStopped)
    }

    @Test
    fun limitStopsPollingAndLogsFailover() {
        val fake = CloudTestSupport.FakeTransport { call ->
            when {
                call.url.endsWith("/v1/tip") -> CloudTestSupport.json(
                    200,
                    tipJson(),
                    mapOf("X-LEC-Load" to "limit", "X-LEC-Failover" to "https://node-b.example"),
                )
                else -> CloudTestSupport.json(200, statusJson())
            }
        }
        val out = monitor(fake).poll(nodeUrl, null, pins, MonitorSnapshot(), minerEnabled = false)
        assertTrue(out.snapshot.pollingStopped)
        assertEquals(0L, out.snapshot.pollingIntervalMs)
        assertEquals(CloudErrorCodes.E_0704, out.snapshot.errorCode)
        assertEquals("https://node-b.example", out.failoverTo)
        assertTrue(out.snapshot.failoverLog.last().contains("Switched from"))
        assertTrue(out.snapshot.failoverLog.last().contains("node-b.example"))
    }

    @Test
    fun node503E1102MapsToFailoverE0704() {
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.json(
                503,
                "{\"error\":{\"lec_code\":\"E-1102\"}}",
                mapOf("X-LEC-Failover" to "https://node-c.example", "X-LEC-Load" to "limit"),
            )
        }
        val out = monitor(fake).poll(nodeUrl, null, pins, MonitorSnapshot())
        assertEquals(CloudErrorCodes.E_0704, out.snapshot.errorCode)
        assertTrue(out.snapshot.pollingStopped)
        assertEquals("https://node-c.example", out.failoverTo)
        assertTrue(out.snapshot.banner!!.contains("E-1102"))
    }

    @Test
    fun pinMismatchInStatusFailsClosedE0703AndPausesMiner() {
        val fake = CloudTestSupport.FakeTransport { call ->
            when {
                call.url.endsWith("/v1/tip") -> CloudTestSupport.json(200, tipJson(), mapOf("X-LEC-Load" to "ok"))
                else -> CloudTestSupport.json(200, statusJson(pvk = "ff".repeat(32)))
            }
        }
        val out = monitor(fake).poll(nodeUrl, null, pins, MonitorSnapshot())
        assertEquals(CloudErrorCodes.E_0703, out.snapshot.errorCode)
        assertTrue(out.snapshot.minerPaused)
        assertTrue(out.snapshot.banner!!.contains("fail-closed"))
    }

    @Test
    fun genesisHeaderMismatchFailsClosed() {
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.json(200, tipJson(), mapOf("X-LEC-Load" to "ok", "X-LEC-Genesis" to "ee".repeat(32)))
        }
        val out = monitor(fake).poll(nodeUrl, null, pins, MonitorSnapshot())
        assertEquals(CloudErrorCodes.E_0703, out.snapshot.errorCode)
    }

    @Test
    fun minerPinsMatchFalsePausesMiner() {
        val fake = CloudTestSupport.FakeTransport { call ->
            when {
                call.url.endsWith("/v1/tip") -> CloudTestSupport.json(200, tipJson(), mapOf("X-LEC-Load" to "ok"))
                call.url.endsWith("/v1/status") -> CloudTestSupport.json(200, statusJson())
                else -> CloudTestSupport.json(200, minerStatusJson(pinsMatch = false))
            }
        }
        val out = monitor(fake).poll(nodeUrl, minerUrl, pins, MonitorSnapshot(), minerEnabled = true)
        assertEquals(CloudErrorCodes.E_0703, out.snapshot.errorCode)
        assertTrue(out.snapshot.minerPaused)
        assertEquals(false, out.snapshot.miner!!.pinsMatch)
    }

    @Test
    fun pausedPollDoesNotTouchNetwork() {
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.json(200, "{}") }
        val out = monitor(fake).poll(nodeUrl, minerUrl, pins, MonitorSnapshot(), paused = true, minerEnabled = true)
        assertTrue(fake.calls.isEmpty())
        assertTrue(out.snapshot.pollingStopped)
        assertTrue(out.snapshot.banner!!.contains("paused"))
    }

    @Test
    fun cronHelpersAndPropagationNote() {
        val m = monitor(CloudTestSupport.FakeTransport { CloudTestSupport.json(200, "{}") })
        assertEquals(listOf("* * * * *"), m.minerCron(paused = false, alarmBoost = false))
        assertEquals(listOf("*/15 * * * *"), m.minerCron(paused = false, alarmBoost = true))
        assertEquals(emptyList<String>(), m.minerCron(paused = true, alarmBoost = false))
        assertEquals(listOf("*/15 * * * *"), m.nodeCron())
        assertTrue(m.cronToggleNote(true).contains("PAUSED"))
        assertTrue(m.cronToggleNote(false).contains("ON"))
        assertTrue(m.cronToggleNote(false).contains("15 minutes"))
    }

    @Test
    fun budgetEstimateNeverExceeds77Percent() {
        for (role in CloudRole.entries) {
            for (boost in listOf(false, true)) {
                val b = CloudBudget.estimate(role, boost)
                assertTrue(b.worstCaseDailyPct <= 77.0)
                assertEquals(96, b.hashesPerInvocation)
                assertEquals(6, b.cpuGuardMs)
                assertNotNull(b.summary)
                if (role == CloudRole.BOTH && boost) assertEquals(0.59, b.leaseCeilingRatio, 0.0001)
            }
        }
    }

    @Test
    fun fetchMinerStatusSupportsMinerEntryShape() {
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.json(
                200,
                "{\"ok\":true,\"role\":\"cloud-miner\",\"mode\":\"alarm-boost\",\"alarm_boost\":true," +
                    "\"pins\":{\"genesis_hash\":\"${CloudTestSupport.GENESIS}\",\"pvk_sha256\":\"${CloudTestSupport.PVK}\",\"circuit_version\":3}," +
                    "\"pins_configured\":true,\"seed_configured\":true,\"peers_json_cards\":2," +
                    "\"budget\":{\"hashes_per_invocation\":96,\"cpu_guard_ms\":6}}",
            )
        }
        val m = monitor(fake).fetchMinerStatus(minerUrl)
        assertTrue(m.ok)
        assertEquals("alarm-boost", m.regime)
        assertEquals(96, m.hashesPerInvocation)
        assertEquals(6, m.cpuGuardMs)
        assertTrue(m.pinsMatch)
        assertEquals(2, m.peersCount)
        assertEquals(CloudTestSupport.PVK, m.pvkSha256)
        assertEquals(3, m.circuitVersion)
    }

    @Test
    fun minerNestedPinsMismatchFailsClosed() {
        val fake = CloudTestSupport.FakeTransport { call ->
            when {
                call.url.endsWith("/v1/tip") -> CloudTestSupport.json(200, tipJson(), mapOf("X-LEC-Load" to "ok"))
                call.url.endsWith("/v1/status") -> CloudTestSupport.json(200, statusJson())
                else -> CloudTestSupport.json(
                    200,
                    "{\"ok\":true,\"mode\":\"cron-only\",\"pins\":{\"pvk_sha256\":\"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\",\"circuit_version\":3},\"pins_configured\":true}",
                )
            }
        }
        val out = monitor(fake).poll(nodeUrl, minerUrl, pins, MonitorSnapshot(), minerEnabled = true)
        assertEquals(CloudErrorCodes.E_0703, out.snapshot.errorCode)
        assertTrue(out.snapshot.minerPaused)
    }

    @Test
    fun liveMinerStatusRegistryPeerCountFallsBackToValidCards() {
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.json(
                200,
                "{\"ok\":true,\"role\":\"cloud-miner\",\"mode\":\"cron-only\",\"pins\":{\"genesis_hash\":\"${CloudTestSupport.GENESIS}\",\"pvk_sha256\":\"${CloudTestSupport.PVK}\",\"circuit_version\":3}," +
                    "\"pins_configured\":true,\"peers_json_cards\":0,\"registry_cached_cards\":1,\"valid_cards\":2," +
                    "\"budget\":{\"hashes_per_invocation\":96,\"cpu_guard_ms\":6}}",
            )
        }
        val m = monitor(fake).fetchMinerStatus(minerUrl)
        assertTrue(m.pinsMatch)
        assertEquals(2, m.peersCount)
    }

    @Test
    fun notModified304StillRefreshesEdgeHeadersWithJitteredInterval() {
        val fake = CloudTestSupport.FakeTransport { call ->
            when {
                call.url.endsWith("/v1/tip") -> CloudTestSupport.json(
                    304,
                    "",
                    mapOf(
                        "X-LEC-Load" to "warn",
                        "X-LEC-Quota" to "read=10;write=20;req=30;solo=5;reset=1900000000",
                    ),
                )
                call.url.endsWith("/v1/status") -> CloudTestSupport.json(200, statusJson())
                else -> CloudTestSupport.json(404, "{}")
            }
        }
        val out = monitor(fake, random = { 0.5 }).poll(nodeUrl, null, pins, MonitorSnapshot(), minerEnabled = false)
        assertNull(out.snapshot.errorCode)
        assertEquals("warn", out.snapshot.edge?.raw)
        assertEquals(5, out.snapshot.edge?.quota?.soloPct)
        assertEquals(60_000L, out.snapshot.pollingIntervalMs)
    }

    @Test
    fun successfulPollClearsStaleBannerFromPreviousFailure() {
        val fake = CloudTestSupport.FakeTransport { call ->
            when {
                call.url.endsWith("/v1/tip") -> CloudTestSupport.json(200, tipJson(), mapOf("X-LEC-Load" to "ok"))
                call.url.endsWith("/v1/status") -> CloudTestSupport.json(200, statusJson())
                else -> CloudTestSupport.json(404, "{}")
            }
        }
        val stale = MonitorSnapshot(errorCode = CloudErrorCodes.E_0706, banner = "old failure")
        val out = monitor(fake).poll(nodeUrl, null, pins, stale, minerEnabled = false)
        assertNull(out.snapshot.errorCode)
        assertNull(out.snapshot.banner)
    }

    @Test
    fun monitorUrlsFollowWorkersDevAllowlist() {
        val m = monitor(CloudTestSupport.FakeTransport { CloudTestSupport.json(200, "{}") })
        assertEquals("https://lec-node.lec-abcd.workers.dev", m.nodeUrl("lec-abcd"))
        assertEquals("https://lec-cloud-miner.lec-abcd.workers.dev", m.minerUrl("lec-abcd"))
        assertTrue(com.lemonz.cloudminer.core.CloudHostAllowlist.isAllowedHost("lec-node.lec-abcd.workers.dev"))
    }
}
