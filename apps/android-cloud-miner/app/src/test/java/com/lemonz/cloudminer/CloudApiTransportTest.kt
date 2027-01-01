package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.CloudApiException
import com.lemonz.cloudminer.core.CloudApiTransport
import com.lemonz.cloudminer.core.CloudErrorCodes
import com.lemonz.cloudminer.core.CloudHostAllowlist
import com.lemonz.cloudminer.core.CloudRedactor
import com.lemonz.cloudminer.core.MultipartWriter
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CloudApiTransportTest {
    private fun blockingTransport() = CloudApiTransport(CloudTestSupport.FakeTransport { CloudTestSupport.json(200, "{}") })

    private fun expectCode(expected: String, block: () -> Unit): CloudApiException {
        try {
            block()
        } catch (e: CloudApiException) {
            assertEquals(expected, e.code)
            return e
        }
        throw AssertionError("expected CloudApiException $expected")
    }

    @Test
    fun allowlistAcceptsOnlyThreeDeployHosts() {
        assertTrue(CloudHostAllowlist.isAllowedHost("api.cloudflare.com"))
        assertTrue(CloudHostAllowlist.isAllowedHost("API.SUPABASE.COM"))
        assertTrue(CloudHostAllowlist.isAllowedHost("lec-node.lec-abcd.workers.dev"))
        assertTrue(CloudHostAllowlist.isAllowedHost("lec-cloud-miner.mahdi.workers.dev"))
        assertFalse(CloudHostAllowlist.isAllowedHost("workers.dev"))
        assertFalse(CloudHostAllowlist.isAllowedHost("evil-workers.dev"))
        assertFalse(CloudHostAllowlist.isAllowedHost("api.cloudflare.com.evil.example"))
        assertFalse(CloudHostAllowlist.isAllowedHost("lec-node.sub.workers.dev.evil.com"))
        assertFalse(CloudHostAllowlist.isAllowedHost("127.0.0.1"))
        assertFalse(CloudHostAllowlist.isAllowedHost(""))
    }

    @Test
    fun rejectsCleartextHttpBeforeAnyConnection() {
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.json(200, "{}") }
        val transport = CloudApiTransport(fake)
        expectCode(CloudErrorCodes.E_0706) {
            transport.execute("GET", "http://api.cloudflare.com/client/v4/user/tokens/verify", emptyMap(), null, null)
        }
        assertTrue(fake.calls.isEmpty())
    }

    @Test
    fun rejectsNonAllowlistedHostBeforeAnyConnection() {
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.json(200, "{}") }
        val transport = CloudApiTransport(fake)
        expectCode(CloudErrorCodes.E_0706) {
            transport.execute("GET", "https://evil.example/steal", emptyMap(), null, null)
        }
        assertTrue(fake.calls.isEmpty())
    }

    @Test
    fun rejectsUserInfoAndNonStandardPort() {
        val transport = blockingTransport()
        expectCode(CloudErrorCodes.E_0706) {
            transport.execute("GET", "https://user:pass@api.cloudflare.com/x", emptyMap(), null, null)
        }
        expectCode(CloudErrorCodes.E_0706) {
            transport.execute("GET", "https://api.cloudflare.com:8443/x", emptyMap(), null, null)
        }
    }

    @Test
    fun rejectsEvery3xxRedirect() {
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.json(302, "{}", mapOf("Location" to "https://evil.example/"))
        }
        val transport = CloudApiTransport(fake)
        val e = expectCode(CloudErrorCodes.E_0706) {
            transport.execute("GET", "https://api.cloudflare.com/client/v4/accounts", emptyMap(), null, null)
        }
        assertEquals(302, e.httpStatus)
        assertTrue(e.message!!.contains("redirect rejected"))
        assertFalse(e.retryable)
    }

    @Test
    fun allowsNotModified304ButNeverFollowsLocationRedirects() {
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.json(304, "", mapOf("X-LEC-Load" to "ok"))
        }
        val transport = CloudApiTransport(fake)
        val resp = transport.execute("GET", "https://lec-node.lec-abcd.workers.dev/v1/tip", emptyMap(), null, null)
        assertEquals(304, resp.status)
        assertEquals("ok", resp.header("x-lec-load"))
    }

    @Test
    fun networkErrorsAreRedactedAndRetryable() {
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.json(200, "{}") }
        fake.failWith = java.io.IOException("failed Authorization: Bearer supersecrettoken123 sbp_fc_ABCDEF123456 cf_SECRETVALUE99")
        val transport = CloudApiTransport(fake)
        val e = expectCode(CloudErrorCodes.E_0706) {
            transport.execute("GET", "https://api.supabase.com/v1/projects", emptyMap(), null, null)
        }
        assertTrue(e.retryable)
        val msg = e.message!!
        assertFalse(msg.contains("supersecrettoken123"))
        assertFalse(msg.contains("sbp_fc_ABCDEF123456"))
        assertFalse(msg.contains("cf_SECRETVALUE99"))
        assertTrue(msg.contains("[REDACTED]"))
    }

    @Test
    fun tokenCharArrayIsZeroizedInFinallyOnSuccessAndError() {
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.json(200, "{}") }
        val transport = CloudApiTransport(fake)
        val token1 = "cf_secret_token_value_123".toCharArray()
        transport.execute("GET", "https://api.cloudflare.com/client/v4/user/tokens/verify", emptyMap(), null, token1)
        assertTrue(token1.all { it == '\u0000' })
        assertEquals("cf_secret_token_value_123", fake.calls.last().authUsed)

        val token2 = "sbp_fc_secret_token_value".toCharArray()
        fake.failWith = java.io.IOException("boom")
        try {
            transport.execute("GET", "https://api.supabase.com/v1/projects", emptyMap(), null, token2)
            throw AssertionError("expected failure")
        } catch (_: CloudApiException) {
        }
        assertTrue(token2.all { it == '\u0000' })
    }

    @Test
    fun stripsCallerSuppliedAuthorizationAndCookieHeaders() {
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.json(200, "{}") }
        val transport = CloudApiTransport(fake)
        val headers = mapOf(
            "Authorization" to "Bearer injected",
            "Cookie" to "session=abc",
            "Accept" to "application/json",
        )
        transport.execute("GET", "https://api.cloudflare.com/client/v4/user/tokens/verify", headers, null, null)
        val sent = fake.calls.last().headers
        assertFalse(sent.containsKey("Authorization"))
        assertFalse(sent.containsKey("Cookie"))
        assertEquals("application/json", sent["Accept"])
    }

    @Test
    fun redactorCoversBearerSbpCfAndSecretPairs() {
        val out = CloudRedactor.redact(
            "Authorization: Bearer abc.def-123 NODE_KEY=deadbeef MINER_SECRET_SEED: cafebabe sbp_fc_123456 cf_TOKENVALUE",
        )
        assertFalse(out.contains("abc.def-123"))
        assertFalse(out.contains("deadbeef"))
        assertFalse(out.contains("cafebabe"))
        assertFalse(out.contains("sbp_fc_123456"))
        assertFalse(out.contains("cf_TOKENVALUE"))
        assertTrue(out.contains("[REDACTED]"))
    }

    @Test
    fun multipartWriterProducesExactGoldenBytes() {
        val parts = listOf(
            MultipartWriter.Part("metadata", null, MultipartWriter.CONTENT_TYPE_JSON, "{\"main_module\":\"worker.mjs\"}".toByteArray()),
            MultipartWriter.Part("worker.mjs", "worker.mjs", MultipartWriter.CONTENT_TYPE_JS_MODULE, "export default {};".toByteArray()),
        )
        val encoded = MultipartWriter.encode(parts, boundary = "----lec0123456789abcdef")
        assertEquals("multipart/form-data; boundary=----lec0123456789abcdef", encoded.contentType)
        val expected = "------lec0123456789abcdef\r\n" +
            "Content-Disposition: form-data; name=\"metadata\"\r\n" +
            "Content-Type: application/json\r\n\r\n" +
            "{\"main_module\":\"worker.mjs\"}\r\n" +
            "------lec0123456789abcdef\r\n" +
            "Content-Disposition: form-data; name=\"worker.mjs\"; filename=\"worker.mjs\"\r\n" +
            "Content-Type: application/javascript+module\r\n\r\n" +
            "export default {};\r\n" +
            "------lec0123456789abcdef--\r\n"
        assertArrayEquals(expected.toByteArray(Charsets.UTF_8), encoded.body)
    }

    @Test
    fun multipartRandomBoundaryHas32HexAndRejectsBadPartName() {
        val b1 = MultipartWriter.randomBoundary()
        val b2 = MultipartWriter.randomBoundary()
        assertTrue(b1.startsWith("----lec"))
        assertEquals(39, b1.length)
        assertTrue(b1 != b2)
        try {
            MultipartWriter.encode(
                listOf(MultipartWriter.Part("bad\"name", null, "application/json", byteArrayOf(1))),
                boundary = "----lecboundary01",
            )
            throw AssertionError("expected failure")
        } catch (_: IllegalArgumentException) {
        }
    }
}
