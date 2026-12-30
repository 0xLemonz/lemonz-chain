package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.ByocNodeValidation
import com.lemonz.cloudminer.core.EdgeHeaders
import com.lemonz.cloudminer.core.NodeUrlPolicy
import com.lemonz.cloudminer.core.validateByocNodeUrl
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NodeUrlPolicyTest {
    @Test
    fun acceptsHttpsByocNodeAndNormalisesTrailingSlash() {
        assertEquals(
            ByocNodeValidation.Ok("https", "https://lec.example.workers.dev"),
            validateByocNodeUrl("https://lec.example.workers.dev/"),
        )
        assertEquals(
            ByocNodeValidation.Ok("https", "https://node.example:8443/base"),
            NodeUrlPolicy.validateByocNodeUrl("https://node.example:8443/base"),
        )
        assertTrue(NodeUrlPolicy.isPinnedHttpsByoc("https://node.example"))
        assertFalse(NodeUrlPolicy.isPinnedHttpsByoc("http://127.0.0.1:8787"))
    }

    @Test
    fun acceptsLoopbackHttpOnlyForDev() {
        assertEquals(ByocNodeValidation.Ok("loopback", "http://127.0.0.1:8787"), validateByocNodeUrl("http://127.0.0.1:8787"))
        assertEquals(ByocNodeValidation.Ok("loopback", "http://localhost:8787"), validateByocNodeUrl("http://localhost:8787"))
        assertEquals(ByocNodeValidation.Ok("loopback", "http://[::1]:8787"), validateByocNodeUrl("http://[::1]:8787"))
        // Remote plaintext is always rejected.
        assertEquals(ByocNodeValidation.Rejected("insecure"), validateByocNodeUrl("http://remote.example"))
        assertEquals(ByocNodeValidation.Rejected("insecure"), validateByocNodeUrl("ftp://node.example"))
    }

    @Test
    fun rejectsCredentialsEmptyAndInvalid() {
        assertEquals(ByocNodeValidation.Rejected("invalid"), validateByocNodeUrl("https://user:pass@node.example"))
        assertEquals(ByocNodeValidation.Rejected("invalid"), validateByocNodeUrl("https://user@node.example"))
        assertEquals(ByocNodeValidation.Rejected("invalid"), validateByocNodeUrl("not a url"))
        assertEquals(ByocNodeValidation.Rejected("empty"), validateByocNodeUrl(""))
        assertEquals(ByocNodeValidation.Rejected("empty"), validateByocNodeUrl("   "))
        assertEquals(ByocNodeValidation.Rejected("empty"), validateByocNodeUrl(null))
    }

    @Test
    fun loopbackAndTorRouteHelpersMatchWebPolicy() {
        assertTrue(EdgeHeaders.isLoopbackUrl("http://127.0.0.1:8118"))
        assertTrue(EdgeHeaders.isLoopbackUrl("http://localhost:8787"))
        assertTrue(EdgeHeaders.isLoopbackUrl("https://[::1]:8443"))
        assertFalse(EdgeHeaders.isLoopbackUrl("http://10.0.0.1:8787"))
        assertFalse(EdgeHeaders.isLoopbackUrl("http://localhost.evil.example"))
        assertTrue(EdgeHeaders.isTorRouteUrl("http://127.0.0.1:8118"))
        assertTrue(EdgeHeaders.isTorRouteUrl("https://abcdef.onion"))
        assertFalse(EdgeHeaders.isTorRouteUrl("http://abcdef.onion"))
        assertFalse(EdgeHeaders.isTorRouteUrl("https://onion"))
    }
}
