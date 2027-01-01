package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.CloudRole
import com.lemonz.cloudminer.core.ReconnectRules
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** "Reconnect existing deployment" URL validation + role detection (#13143). */
class ReconnectRulesTest {
    private val nodeUrl = "https://lec-node.lec-abcd.workers.dev"
    private val minerUrl = "https://lec-cloud-miner.lec-abcd.workers.dev"

    @Test
    fun onlyNodeDerivesNodeRole() {
        val r = ReconnectRules.validate("  $nodeUrl/  ", "")
        assertTrue(r is ReconnectRules.Result.Ok)
        r as ReconnectRules.Result.Ok
        assertEquals(CloudRole.NODE, r.role)
        assertEquals(nodeUrl, r.nodeUrl)
        assertNull(r.minerUrl)
    }

    @Test
    fun onlyMinerDerivesMinerRole() {
        val r = ReconnectRules.validate("", minerUrl)
        assertTrue(r is ReconnectRules.Result.Ok)
        val ok = r as ReconnectRules.Result.Ok
        assertEquals(CloudRole.MINER, ok.role)
        assertNull(ok.nodeUrl)
        assertEquals(minerUrl, ok.minerUrl)
    }

    @Test
    fun bothUrlsDeriveBothRoleAndNormalizeHostCase() {
        val r = ReconnectRules.validate(
            "https://LEC-Node.LEC-ABCD.workers.dev",
            "$minerUrl:443/",
        )
        assertTrue(r is ReconnectRules.Result.Ok)
        val ok = r as ReconnectRules.Result.Ok
        assertEquals(CloudRole.BOTH, ok.role)
        assertEquals(nodeUrl, ok.nodeUrl)
        assertEquals(minerUrl, ok.minerUrl)
    }

    @Test
    fun rejectsBlankHttpDisallowedHostAndPaths() {
        assertTrue(ReconnectRules.validate("", "") is ReconnectRules.Result.Invalid)
        assertTrue(ReconnectRules.validate("http://lec-node.lec-abcd.workers.dev", "") is ReconnectRules.Result.Invalid)
        assertTrue(ReconnectRules.validate("https://evil.example.com", "") is ReconnectRules.Result.Invalid)
        assertTrue(ReconnectRules.validate("https://lec-node.lec-abcd.workers.dev/some/path", "") is ReconnectRules.Result.Invalid)
        assertTrue(ReconnectRules.validate("$nodeUrl?x=1", "") is ReconnectRules.Result.Invalid)
        assertTrue(ReconnectRules.validate("https://user:pass@lec-node.lec-abcd.workers.dev", "") is ReconnectRules.Result.Invalid)
        assertTrue(ReconnectRules.validate("https://lec-node.lec-abcd.workers.dev:8443", "") is ReconnectRules.Result.Invalid)
        assertTrue(ReconnectRules.validate("https://api.cloudflare.com", "") is ReconnectRules.Result.Invalid)
        // bidi-hidden URL is sanitized before validation and still accepted.
        val hidden = "https://lec-node.lec-abcd.workers.dev\u202E"
        assertTrue(ReconnectRules.validate(hidden, "") is ReconnectRules.Result.Ok)
    }
}
