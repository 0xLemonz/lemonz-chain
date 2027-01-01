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
    fun liveMinerPinsNullWithPinsErrorIsParsedAndFailsClosedAtPoll() {
        // Live Phase 19 miner /status (before the Phase 20 fix): pins=null, pins_configured=false.
        val fake = CloudTestSupport.FakeTransport { call ->
            when {
                call.url.endsWith("/v1/tip") -> CloudTestSupport.json(200, tipJson(), mapOf("X-LEC-Load" to "ok"))
                call.url.endsWith("/v1/status") -> CloudTestSupport.json(200, statusJson())
                else -> CloudTestSupport.json(
                    200,
                    "{\"ok\":true,\"role\":\"cloud-miner\",\"mode\":\"cron-only\",\"pins\":null," +
                        "\"pins_configured\":false,\"pins_error\":\"EXPECTED_GENESIS_HASH (64-hex) is required\"," +
                        "\"seed_configured\":true,\"payout_address_configured\":false,\"payout_is_placeholder\":true}",
                )
            }
        }
        val m = monitor(fake).fetchMinerStatus(minerUrl)
        assertFalse(m.pinsConfigured)
        assertFalse(m.pinsMatch)
        assertEquals("EXPECTED_GENESIS_HASH (64-hex) is required", m.pinsError)
        val out = monitor(fake).poll(nodeUrl, minerUrl, pins, MonitorSnapshot(), minerEnabled = true)
        assertEquals(CloudErrorCodes.E_0703, out.snapshot.errorCode)
        assertTrue(out.snapshot.minerPaused)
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

    // ---- Phase 19: full real node/shielded/miner fields for the role-scoped dashboard ----
    private fun fullStatusJson() =
        "{\"ok\":true,\"chain_id\":\"lec-cloud-1\",\"network_id\":1,\"height\":42,\"finalized_height\":41,\"epoch\":2," +
            "\"qc_phase\":\"bootstrap_5_7\",\"finality_model\":\"bootstrap 5/7 testnet\",\"finality_quorum\":\"5/7\"," +
            "\"validator_count\":7,\"public_tx_count\":9,\"peers\":4,\"storage_backend\":\"do\"," +
            "\"genesis_hash\":\"${CloudTestSupport.GENESIS}\",\"pvk_sha256\":\"${CloudTestSupport.PVK}\",\"circuit_version\":3," +
            "\"pq_capability\":{\"supported\":true},\"watchdog\":{\"external_ratio\":0.12},\"load\":\"ok\"," +
            "\"lease_ceiling_ratio\":0.65,\"sync\":{\"syncing\":false,\"halted\":false,\"halt_reason\":null}," +
            "\"solo\":{\"cap\":10000,\"reserved\":250,\"pct\":3,\"max_clients\":8,\"min_interval_s\":30}}"

    @Test
    fun fetchNodeStatusParsesFullRealStatusFields() {
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.json(200, fullStatusJson()) }
        val n = monitor(fake).fetchNodeStatus(nodeUrl)
        assertEquals("lec-cloud-1", n.chainId)
        assertEquals("1", n.networkId)
        assertEquals("bootstrap 5/7 testnet", n.finalityModel)
        assertEquals("5/7", n.finalityQuorum)
        assertEquals(7, n.validatorCount)
        assertEquals(9L, n.publicTxCount)
        assertEquals(4, n.peersCount)
        assertEquals("do", n.storageBackend)
        assertEquals("ok", n.loadState)
        assertEquals(0.65, n.leaseCeilingRatio!!, 0.0001)
        assertFalse(n.syncSyncing)
        assertFalse(n.syncHalted)
        assertEquals(3, n.soloPct)
        assertEquals(10000, n.soloCap)
        assertEquals(250, n.soloReserved)
        assertEquals(8, n.soloMaxClients)
        assertEquals(30, n.soloMinIntervalS)
    }

    @Test
    fun fetchShieldedStatusParsesMaspAndTransactionCounters() {
        val json = "{\"ok\":true,\"height\":42,\"finalized_height\":41,\"shielded_circuit_version\":1," +
            "\"masp_circuit_version\":3,\"active_shielded_versions\":[1,2,3],\"shielded_note_tree_size\":17," +
            "\"shielded_note_root\":\"abcd\",\"shielded_nullifier_count\":5,\"shielded_valid_anchor_count\":6," +
            "\"shielded_subtree_count\":2,\"shielded_tx_count\":4,\"shielded_block_count\":3," +
            "\"shielded_last_height\":41,\"shielded_pending_count\":1,\"shielded_pending_includable\":1," +
            "\"shielded_leaf_count\":17,\"shielded_pool_supply_lem\":\"3400000000\",\"shielded_mint_count\":2," +
            "\"shielded_pending_mint_count\":0,\"shield_tx_count\":7,\"shield_pending_count\":0," +
            "\"unshield_tx_count\":1,\"unshield_pending_count\":2,\"total_shielded_lec_lem\":\"3800000000\"," +
            "\"masp_lec_pool_lem\":\"400000000\",\"turnstile_ok\":true,\"masp_v3_enabled\":true," +
            "\"shielded_only_active\":true,\"shielded_only_height\":30,\"masp_asset_count\":5," +
            "\"masp_pending_count\":2,\"masp_pending_includable\":1,\"masp_tx_count\":8,\"masp_leaf_count\":12,\"ts\":1800000000}"
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.json(200, json) }
        val s = monitor(fake).fetchShieldedStatus(nodeUrl)
        assertTrue(s.ok)
        assertEquals(17L, s.noteTreeSize)
        assertEquals("1,2,3", s.activeVersions)
        assertEquals(1, s.shieldedCircuitVersion)
        assertEquals(3, s.maspCircuitVersion)
        assertTrue(s.maspV3Enabled)
        assertTrue(s.shieldedOnlyActive)
        assertEquals(30L, s.shieldedOnlyHeight)
        assertEquals(5, s.maspAssetCount)
        assertEquals(2L, s.maspPendingCount)
        assertEquals(1, s.maspPendingIncludable)
        assertEquals(8L, s.maspTxCount)
        assertEquals(12L, s.maspLeafCount)
        assertEquals(17L, s.shieldedLeafCount)
        assertEquals("3400000000", s.shieldedPoolSupplyLem)
        assertEquals("3800000000", s.totalShieldedLecLem)
        assertEquals("400000000", s.maspLecPoolLem)
        assertEquals(true, s.turnstileOk)
        assertEquals(4L, s.shieldedTxCount)
        assertEquals(1L, s.shieldedPendingCount)
        assertEquals(7L, s.shieldTxCount)
        assertEquals(1L, s.unshieldTxCount)
        assertEquals(2L, s.unshieldPendingCount)
        assertEquals(1800000000L, s.ts)
        assertNull(fake.calls.last().authUsed)
    }

    @Test
    fun pollAttachesShieldedStatusToNodeSnapshot() {
        val fake = CloudTestSupport.FakeTransport { call ->
            when {
                call.url.endsWith("/v1/tip") -> CloudTestSupport.json(200, tipJson(), mapOf("X-LEC-Load" to "ok"))
                call.url.endsWith("/v1/status") -> CloudTestSupport.json(200, statusJson())
                call.url.endsWith("/v1/shielded/status") -> CloudTestSupport.json(
                    200,
                    "{\"ok\":true,\"masp_v3_enabled\":true,\"shielded_only_active\":true,\"masp_asset_count\":3,\"shielded_note_tree_size\":9}",
                )
                else -> CloudTestSupport.json(404, "{}")
            }
        }
        val out = monitor(fake).poll(nodeUrl, null, pins, MonitorSnapshot(), minerEnabled = false)
        assertNull(out.snapshot.errorCode)
        val s = out.snapshot.node!!.shielded!!
        assertTrue(s.maspV3Enabled)
        assertTrue(s.shieldedOnlyActive)
        assertEquals(3, s.maspAssetCount)
        assertEquals(9L, s.noteTreeSize)
        assertTrue(fake.calls.any { it.url.endsWith("/v1/shielded/status") && it.authUsed == null })
    }

    @Test
    fun shieldedStatusFailureDoesNotBreakNodePoll() {
        val fake = CloudTestSupport.FakeTransport { call ->
            when {
                call.url.endsWith("/v1/tip") -> CloudTestSupport.json(200, tipJson(), mapOf("X-LEC-Load" to "ok"))
                call.url.endsWith("/v1/status") -> CloudTestSupport.json(200, statusJson())
                call.url.endsWith("/v1/shielded/status") -> CloudTestSupport.json(404, "{}")
                else -> CloudTestSupport.json(404, "{}")
            }
        }
        val out = monitor(fake).poll(nodeUrl, null, pins, MonitorSnapshot(), minerEnabled = false)
        assertNull(out.snapshot.errorCode)
        assertEquals(42L, out.snapshot.node!!.height)
        assertNull(out.snapshot.node!!.shielded)
    }

    @Test
    fun fetchMinerStatusParsesFullRealMinerEntryShape() {
        val json = "{\"ok\":true,\"role\":\"cloud-miner\",\"mode\":\"cron-only\",\"alarm_boost\":false," +
            "\"cron\":\"* * * * *\",\"pins\":{\"genesis_hash\":\"${CloudTestSupport.GENESIS}\"," +
            "\"pvk_sha256\":\"${CloudTestSupport.PVK}\",\"circuit_version\":3},\"pins_configured\":true," +
            "\"seed_configured\":true,\"payout_address_configured\":true,\"payout_is_placeholder\":false," +
            "\"peers_json_cards\":0,\"peers_registry_configured\":true,\"registry_url_valid\":true," +
            "\"registry_ok\":true,\"registry_last_refresh_at\":1800000000,\"registry_last_attempt_at\":1800000010," +
            "\"registry_cached_cards\":2,\"registry_refresh_due\":false,\"registry_rollback_rejected\":false," +
            "\"card_source\":\"registry\",\"total_peer_cards\":3,\"valid_peer_cards\":2,\"expired_peer_cards\":1," +
            "\"invalid_peer_cards\":0,\"valid_cards\":2,\"nearest_card_valid_until\":1800003600," +
            "\"card_valid_until\":1800007200,\"cards_expired\":false,\"ts\":1800000000," +
            "\"budget\":{\"hashes_per_invocation\":96,\"cpu_guard_ms\":6,\"ticks_per_day\":1440," +
            "\"hashes_per_day\":138240,\"alarm_boost_ms\":30000,\"alarm_boost_max_per_day\":2880,\"probe_timeout_ms\":2500}}"
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.json(200, json) }
        val m = monitor(fake).fetchMinerStatus(minerUrl)
        assertEquals("cloud-miner", m.role)
        assertEquals("cron-only", m.mode)
        assertFalse(m.alarmBoost)
        assertEquals("* * * * *", m.cron)
        assertTrue(m.seedConfigured)
        assertTrue(m.payoutAddressConfigured)
        assertFalse(m.payoutIsPlaceholder)
        assertTrue(m.registryConfigured)
        assertTrue(m.registryUrlValid)
        assertEquals(true, m.registryOk)
        assertTrue(m.registryKnown)
        assertNull(m.registryNote)
        assertEquals(1800000000L, m.registryLastRefreshAt)
        assertEquals(1800000010L, m.registryLastAttemptAt)
        assertEquals(2, m.registryCachedCards)
        assertEquals("registry", m.cardSource)
        assertEquals(3, m.totalPeerCards)
        assertEquals(2, m.validPeerCards)
        assertEquals(1, m.expiredPeerCards)
        assertEquals(0, m.invalidPeerCards)
        assertEquals(1800003600L, m.nearestCardValidUntil)
        assertEquals(1800007200L, m.cardValidUntil)
        assertFalse(m.cardsExpired)
        assertEquals(1440, m.ticksPerDay)
        assertEquals(138240L, m.hashesPerDay)
        assertEquals(30000L, m.alarmBoostMs)
        assertEquals(2880, m.alarmBoostMaxPerDay)
        assertEquals(2500, m.probeTimeoutMs)
        assertEquals(1800000000L, m.ts)
        assertEquals(2, m.peersCount)
        assertNull(fake.calls.last().authUsed)
    }

    // ---- Phase 21B (A-04): honest registry_ok tri-state + ?refresh=1 probe ----

    @Test
    fun minerStatusRegistryNullOnColdIsolateStaysNullNotFalse() {
        val json = "{\"ok\":true,\"role\":\"cloud-miner\",\"mode\":\"cron-only\",\"pins_match\":true," +
            "\"registry_ok\":null,\"registry_known\":false,\"registry_note\":\"cold-isolate\"," +
            "\"registry_probe_supported\":true,\"card_source\":\"none\",\"valid_peer_cards\":0," +
            "\"peers_json_cards\":0,\"registry_cached_cards\":0,\"registry_refresh_due\":true}"
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.json(200, json) }
        val m = monitor(fake).fetchMinerStatus(minerUrl)
        assertNull(m.registryOk)
        assertFalse(m.registryKnown)
        assertEquals("cold-isolate", m.registryNote)
        assertTrue(m.registryProbeSupported)
        assertEquals("none", m.cardSource)
        assertEquals(0, m.validPeerCards)
    }

    @Test
    fun minerStatusRegistryKnownTrueAfterProbe() {
        val json = "{\"ok\":true,\"pins_match\":true,\"registry_ok\":true,\"registry_known\":true," +
            "\"registry_note\":null,\"registry_probe_supported\":true,\"card_source\":\"registry\"," +
            "\"valid_peer_cards\":1,\"registry_cached_cards\":1}"
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.json(200, json) }
        val m = monitor(fake).fetchMinerStatus(minerUrl)
        assertEquals(true, m.registryOk)
        assertTrue(m.registryKnown)
        assertNull(m.registryNote)
        assertTrue(m.registryProbeSupported)
        assertEquals("registry", m.cardSource)
        assertEquals(1, m.validPeerCards)
    }

    @Test
    fun minerStatusOldWorkerWithoutNewFieldsIsBackwardCompatible() {
        // Old worker: boolean registry_ok but no registry_known/note/probe_supported.
        val oldBool = "{\"ok\":true,\"pins_match\":true,\"registry_ok\":true}"
        val m1 = monitor(CloudTestSupport.FakeTransport { CloudTestSupport.json(200, oldBool) }).fetchMinerStatus(minerUrl)
        assertEquals(true, m1.registryOk)
        assertTrue(m1.registryKnown)
        assertNull(m1.registryNote)
        assertFalse(m1.registryProbeSupported)

        // Old worker with a null/absent registry_ok: unknown stays unknown, probe unsupported.
        val oldNull = "{\"ok\":true,\"pins_match\":true,\"registry_ok\":null}"
        val m2 = monitor(CloudTestSupport.FakeTransport { CloudTestSupport.json(200, oldNull) }).fetchMinerStatus(minerUrl)
        assertNull(m2.registryOk)
        assertFalse(m2.registryKnown)
        assertFalse(m2.registryProbeSupported)

        val missing = "{\"ok\":true,\"pins_match\":true}"
        val m3 = monitor(CloudTestSupport.FakeTransport { CloudTestSupport.json(200, missing) }).fetchMinerStatus(minerUrl)
        assertNull(m3.registryOk)
        assertFalse(m3.registryKnown)
    }

    @Test
    fun fetchMinerStatusRefreshRegistryHitsStatusRefreshQuery() {
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.json(200, minerStatusJson()) }
        val m = monitor(fake)
        m.fetchMinerStatus(minerUrl)
        assertEquals(minerUrl + "/status", fake.calls.last().url)
        assertFalse(fake.calls.last().url.contains("refresh=1"))
        m.fetchMinerStatus(minerUrl, refreshRegistry = true)
        assertEquals(minerUrl + "/status?refresh=1", fake.calls.last().url)
        assertNull(fake.calls.last().authUsed) // still token-free
    }

    @Test
    fun regularPollNeverRequestsRegistryRefresh() {
        val fake = CloudTestSupport.FakeTransport { call ->
            when {
                call.url.endsWith("/v1/tip") -> CloudTestSupport.json(200, tipJson(), mapOf("X-LEC-Load" to "ok"))
                call.url.endsWith("/v1/status") -> CloudTestSupport.json(200, statusJson())
                call.url.endsWith("/status") -> CloudTestSupport.json(200, minerStatusJson())
                else -> CloudTestSupport.json(404, "{}")
            }
        }
        monitor(fake).poll(nodeUrl, minerUrl, pins, MonitorSnapshot(), minerEnabled = true)
        assertTrue(fake.calls.isNotEmpty())
        assertTrue(fake.calls.none { it.url.contains("refresh=1") })
    }

    @Test
    fun reconnectPinsWithBlankGenesisAndPvkSkipPinComparison() {
        val reconnectPins = DeployedPins(
            genesisHash = "",
            pvkSha256 = "",
            circuitVersion = 0,
            nodeId = null,
            nodeUrl = nodeUrl,
            minerUrl = minerUrl,
            bundleSha256 = "",
            recordedAtMs = 0L,
        )
        val fake = CloudTestSupport.FakeTransport { call ->
            when {
                call.url.endsWith("/v1/tip") -> CloudTestSupport.json(200, tipJson(), mapOf("X-LEC-Load" to "ok"))
                call.url.endsWith("/v1/status") -> CloudTestSupport.json(200, statusJson())
                call.url.endsWith("/v1/shielded/status") -> CloudTestSupport.json(200, "{\"ok\":true}")
                call.url.endsWith("/status") -> CloudTestSupport.json(200, minerStatusJson())
                else -> CloudTestSupport.json(404, "{}")
            }
        }
        val out = monitor(fake).poll(nodeUrl, minerUrl, reconnectPins, MonitorSnapshot(), minerEnabled = true)
        assertNull(out.snapshot.errorCode)
        assertEquals(42L, out.snapshot.node!!.height)
        assertNotNull(out.snapshot.miner)
        assertTrue(out.snapshot.miner!!.pinsMatch)
    }
}
