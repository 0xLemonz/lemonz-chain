package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.CloudApiTransport
import com.lemonz.cloudminer.core.CloudMonitor
import com.lemonz.cloudminer.core.PeerSyncDisplayRules
import com.lemonz.cloudminer.core.PeerSyncTone
import com.lemonz.cloudminer.core.isBundleOutdated
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Phase 22A/23C — JUnit coverage for the peer-sync `/v1/status` fields and the one-tap
 * bundle drift helper used by the Home update banner.
 */
class PeerSyncUiTest {
    private val nodeUrl = "https://lec-node.lec-abcd.workers.dev"

    private fun monitor(fake: CloudTestSupport.FakeTransport): CloudMonitor =
        CloudMonitor(CloudApiTransport(fake), clock = { 2_000L }, random = { 0.5 })

    private fun statusWithPeerSync() =
        "{\"ok\":true,\"height\":41,\"finalized_height\":40,\"epoch\":2,\"qc_phase\":\"bootstrap_5_7\"," +
            "\"pq_capability\":{\"supported\":true},\"storage_backend\":\"do\",\"genesis_hash\":\"${CloudTestSupport.GENESIS}\"," +
            "\"pvk_sha256\":\"${CloudTestSupport.PVK}\",\"circuit_version\":3,\"peers\":2,\"peer_count\":3," +
            "\"sync_state\":\"synced\",\"last_sync_at\":1798765200,\"last_sync_peer\":\"https://lec-edge.lemonz-chain.workers.dev\"," +
            "\"last_sync_height\":41,\"last_sync_error\":null," +
            "\"sync\":{\"syncing\":false,\"halted\":false,\"halt_reason\":null}}"

    @Test
    fun fetchNodeStatusParsesPeerSyncFields() {
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.json(200, statusWithPeerSync()) }
        val n = monitor(fake).fetchNodeStatus(nodeUrl)
        assertEquals("synced", n.syncState)
        assertEquals(3, n.peerCount)
        assertEquals(2, n.peersCount)
        assertEquals(1798765200L, n.lastSyncAt)
        assertEquals("https://lec-edge.lemonz-chain.workers.dev", n.lastSyncPeer)
        assertEquals(41L, n.lastSyncHeight)
        assertEquals("", n.lastSyncError)
        assertNull(fake.calls.last().authUsed)
    }

    @Test
    fun fetchNodeStatusParsesSyncErrorAndKeepsHonestBlanks() {
        val json = "{\"ok\":true,\"height\":10,\"peers\":1,\"peer_count\":0,\"sync_state\":\"error\"," +
            "\"last_sync_at\":null,\"last_sync_peer\":null,\"last_sync_height\":null," +
            "\"last_sync_error\":\"registry timeout\"}"
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.json(200, json) }
        val n = monitor(fake).fetchNodeStatus(nodeUrl)
        assertEquals("error", n.syncState)
        assertEquals(0, n.peerCount)
        assertNull(n.lastSyncAt)
        assertNull(n.lastSyncHeight)
        assertEquals("", n.lastSyncPeer)
        assertEquals("registry timeout", n.lastSyncError)
    }

    @Test
    fun olderNodeWithoutPeerSyncFieldsFallsBackHonestly() {
        val json = "{\"ok\":true,\"height\":10,\"finalized_height\":9,\"peers\":4}"
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.json(200, json) }
        val n = monitor(fake).fetchNodeStatus(nodeUrl)
        assertEquals("", n.syncState)
        assertEquals(4, n.peersCount)
        // peer_count omitted → honest fallback to the legacy `peers` counter.
        assertEquals(4, n.peerCount)
        assertNull(n.lastSyncHeight)
        val display = PeerSyncDisplayRules.display(n.syncState)
        assertEquals(PeerSyncDisplayRules.DISABLED, display.wire)
        assertEquals(PeerSyncTone.NEUTRAL, display.tone)
        assertFalse(display.active)
    }

    @Test
    fun syncStateDisplayMappingIsHonest() {
        val synced = PeerSyncDisplayRules.display("synced")
        assertEquals(PeerSyncDisplayRules.SYNCED, synced.wire)
        assertEquals(PeerSyncTone.OK, synced.tone)
        assertTrue(synced.active)

        assertEquals(PeerSyncTone.PROGRESS, PeerSyncDisplayRules.display("behind").tone)
        assertEquals(PeerSyncTone.PROGRESS, PeerSyncDisplayRules.display("syncing").tone)
        assertEquals(PeerSyncTone.NEUTRAL, PeerSyncDisplayRules.display("disabled").tone)
        assertEquals(PeerSyncTone.WARN, PeerSyncDisplayRules.display("error").tone)
        // unknown / blank must never be reported as synced.
        assertEquals(PeerSyncDisplayRules.DISABLED, PeerSyncDisplayRules.display("").wire)
        assertEquals(PeerSyncDisplayRules.DISABLED, PeerSyncDisplayRules.display("wat").wire)
        assertEquals(PeerSyncTone.NEUTRAL, PeerSyncDisplayRules.display(null).tone)
        // case-insensitive + trimmed wire input.
        assertEquals(PeerSyncDisplayRules.SYNCED, PeerSyncDisplayRules.display(" SYNCED ").wire)
    }

    @Test
    fun bundleOutdatedComparesDeployedHashWithCurrentBuildHash() {
        val deployed = "97df1faa".padEnd(64, '0')
        val current = "f66fb213ab3747ec6171d4fe0457f37b97a39196c8eec889d04ddab65a831a92"
        assertTrue(isBundleOutdated(deployed, current))
        assertTrue(isBundleOutdated(deployed.uppercase(), current))
        assertTrue(isBundleOutdated(" $deployed ", current))
        assertFalse(isBundleOutdated(current, current))
        assertFalse(isBundleOutdated(current.uppercase(), current))
        // blank hashes (reconnect-only deployment / no record) never count as outdated.
        assertFalse(isBundleOutdated("", current))
        assertFalse(isBundleOutdated(null, current))
        assertFalse(isBundleOutdated(deployed, ""))
        assertFalse(isBundleOutdated(deployed, null))
    }
}
