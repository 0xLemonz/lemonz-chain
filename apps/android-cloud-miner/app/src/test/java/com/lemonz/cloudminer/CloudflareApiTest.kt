package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.CloudApiException
import com.lemonz.cloudminer.core.CloudApiTransport
import com.lemonz.cloudminer.core.CloudCredentialSanitizer
import com.lemonz.cloudminer.core.CloudErrorCodes
import com.lemonz.cloudminer.core.CloudHttpTransport
import com.lemonz.cloudminer.core.CloudflareApi
import com.lemonz.cloudminer.core.JsonVal
import com.lemonz.cloudminer.core.MultipartWriter
import com.lemonz.cloudminer.core.fieldOrNull
import com.lemonz.cloudminer.core.strOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CloudflareApiTest {
    private val token get() = "cf_TESTTOKEN_1234567890".toCharArray()
    private val sleeps = ArrayList<Long>()

    private fun api(fake: CloudTestSupport.FakeTransport): CloudflareApi =
        CloudflareApi(CloudApiTransport(fake), sleep = { sleeps.add(it) }, clock = { 1_800_000_000_000L })

    private fun failing(code: String, block: () -> Unit): CloudApiException {
        try {
            block()
        } catch (e: CloudApiException) {
            assertEquals(code, e.code)
            return e
        }
        throw AssertionError("expected CloudApiException $code")
    }

    @Test
    fun verifyTokenParsesActiveTokenAndExpiryWarning() {
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.cfOk("{\"id\":\"tok-12345678\",\"status\":\"active\",\"expires_on\":\"2027-01-05T00:00:00Z\"}")
        }
        val v = api(fake).verifyToken(token)
        assertEquals("tok-12345678", v.id)
        assertEquals("active", v.status)
        assertTrue(v.expiresSoon) // < 30 days before 2027-01-05 from 2027-01-15
        assertEquals("https://api.cloudflare.com/client/v4/user/tokens/verify", fake.calls.last().url)
        assertEquals("cf_TESTTOKEN_1234567890", fake.calls.last().authUsed)
    }

    @Test
    fun verifyTokenRejectsDisabledOrExpiredStatus() {
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.cfOk("{\"id\":\"tok-1\",\"status\":\"expired\"}")
        }
        failing(CloudErrorCodes.E_0701) { api(fake).verifyToken(token) }
    }

    @Test
    fun listAccounts403SurfacesManualAccountIdPath() {
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.cfErr(403, 10000, "Authentication error")
        }
        val e = failing(CloudErrorCodes.E_0701) { api(fake).listAccounts(token) }
        assertTrue(e.accountIdRequired)
        assertTrue(e.message!!.contains("Account ID"))
    }

    @Test
    fun invalidAccountIdIsRejectedBeforeAnyRequest() {
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.cfOk("{}") }
        failing(CloudErrorCodes.E_0701) { api(fake).getAccount(token, "../escape") }
        failing(CloudErrorCodes.E_0701) { api(fake).getSubdomain(token, "ABC") }
        assertTrue(fake.calls.isEmpty())
    }

    @Test
    fun uploadWorkerSendsMultipartWithExactPartTypesAndObjectMigrations() {
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.cfOk("{\"id\":\"lec-node\",\"etag\":\"etag-1\"}")
        }
        val metadata = JsonVal.obj(
            "main_module" to JsonVal.str("worker.mjs"),
            "compatibility_date" to JsonVal.str("2026-12-01"),
            "compatibility_flags" to JsonVal.Arr(listOf(JsonVal.str("webcrypto_ed25519_spec_verify"))),
            "rules" to JsonVal.Arr(
                listOf(
                    JsonVal.obj(
                        "type" to JsonVal.str("CompiledWasm"),
                        "globs" to JsonVal.Arr(listOf(JsonVal.str("**/*.wasm"))),
                        "fallthrough" to JsonVal.bool(true),
                    ),
                ),
            ),
            "bindings" to JsonVal.Arr(
                listOf(
                    JsonVal.obj("type" to JsonVal.str("plain_text"), "name" to JsonVal.str("CHAIN_ID"), "text" to JsonVal.str("lec-cloud-1")),
                ),
            ),
            "migrations" to JsonVal.obj(
                "new_tag" to JsonVal.str("v1"),
                "new_sqlite_classes" to JsonVal.Arr(listOf(JsonVal.str("ChainDO"))),
            ),
            "observability" to JsonVal.obj("enabled" to JsonVal.bool(false)),
        )
        val modules = listOf(
            MultipartWriter.Part("worker.mjs", "worker.mjs", MultipartWriter.CONTENT_TYPE_JS_MODULE, "export default {};".toByteArray()),
            MultipartWriter.Part("gate.wasm", "gate.wasm", MultipartWriter.CONTENT_TYPE_WASM, byteArrayOf(0, 0x61, 0x73, 0x6d)),
        )
        val result = api(fake).uploadWorker(token, CloudTestSupport.ACCOUNT_ID, "lec-node", metadata, modules)
        assertEquals("lec-node", result.id)
        assertEquals("etag-1", result.etag)
        val call = fake.calls.last()
        assertEquals("PUT", call.method)
        assertTrue(call.url.endsWith("/accounts/${CloudTestSupport.ACCOUNT_ID}/workers/scripts/lec-node"))
        val contentType = call.headers["Content-Type"]!!
        assertTrue(contentType.startsWith("multipart/form-data; boundary="))
        val boundary = contentType.substringAfter("boundary=")
        val body = CloudTestSupport.bodyText(call)
        assertTrue(body.contains("--$boundary\r\nContent-Disposition: form-data; name=\"metadata\"\r\nContent-Type: application/json\r\n\r\n"))
        assertTrue(body.contains("Content-Disposition: form-data; name=\"worker.mjs\"; filename=\"worker.mjs\"\r\nContent-Type: application/javascript+module\r\n\r\n"))
        assertTrue(body.contains("Content-Disposition: form-data; name=\"gate.wasm\"; filename=\"gate.wasm\"\r\nContent-Type: application/wasm\r\n\r\n"))
        assertTrue(body.contains("\"migrations\":{\"new_sqlite_classes\":[\"ChainDO\"],\"new_tag\":\"v1\"}"))
        assertTrue(body.trimEnd().endsWith("--$boundary--"))
        assertFalse(body.contains("MINER_SECRET_SEED"))
    }

    @Test
    fun uploadRejectsArrayMigrations() {
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.cfOk("{}") }
        val metadata = JsonVal.obj(
            "main_module" to JsonVal.str("worker.mjs"),
            "bindings" to JsonVal.Arr(emptyList()),
            "migrations" to JsonVal.Arr(listOf(JsonVal.obj("new_tag" to JsonVal.str("v1")))),
        )
        try {
            api(fake).uploadWorker(
                token, CloudTestSupport.ACCOUNT_ID, "lec-node", metadata,
                listOf(MultipartWriter.Part("worker.mjs", "worker.mjs", MultipartWriter.CONTENT_TYPE_JS_MODULE, byteArrayOf(1))),
            )
            throw AssertionError("expected failure")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("object"))
        }
        assertTrue(fake.calls.isEmpty())
    }

    @Test
    fun uploadRejectsSecretBindingsAndRawAddress() {
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.cfOk("{}") }
        val cfApi = api(fake)
        val module = listOf(MultipartWriter.Part("worker.mjs", "worker.mjs", MultipartWriter.CONTENT_TYPE_JS_MODULE, byteArrayOf(1)))

        fun metadataWith(binding: JsonVal): JsonVal = JsonVal.obj(
            "main_module" to JsonVal.str("worker.mjs"),
            "bindings" to JsonVal.Arr(listOf(binding)),
            "migrations" to JsonVal.obj("new_tag" to JsonVal.str("v1"), "new_sqlite_classes" to JsonVal.Arr(listOf(JsonVal.str("X")))),
        )

        val seedBinding = JsonVal.obj(
            "type" to JsonVal.str("plain_text"),
            "name" to JsonVal.str("MINER_SECRET_SEED"),
            "text" to JsonVal.str("deadbeef"),
        )
        try {
            cfApi.uploadWorker(token, CloudTestSupport.ACCOUNT_ID, "lec-cloud-miner", metadataWith(seedBinding), module)
            throw AssertionError("expected failure")
        } catch (_: IllegalArgumentException) {
        }

        val secretTextBinding = JsonVal.obj(
            "type" to JsonVal.str("secret_text"),
            "name" to JsonVal.str("OTHER"),
            "text" to JsonVal.str("x"),
        )
        try {
            cfApi.uploadWorker(token, CloudTestSupport.ACCOUNT_ID, "lec-cloud-miner", metadataWith(secretTextBinding), module)
            throw AssertionError("expected failure")
        } catch (_: IllegalArgumentException) {
        }

        val address = "zud1q9zqz2cqexwc764ky7p0pds4e2vgw40ux4tcmxr2vzrnqkqfq8829vt80eku"
        val addressBinding = JsonVal.obj(
            "type" to JsonVal.str("plain_text"),
            "name" to JsonVal.str("PAYOUT"),
            "text" to JsonVal.str(address),
        )
        try {
            cfApi.uploadWorker(token, CloudTestSupport.ACCOUNT_ID, "lec-cloud-miner", metadataWith(addressBinding), module)
            throw AssertionError("expected failure")
        } catch (_: IllegalArgumentException) {
        }
        assertTrue(fake.calls.isEmpty())
    }

    @Test
    fun patchSecretsBulkUsesSecretTextOnly() {
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.cfOk("{}") }
        api(fake).patchSecretsBulk(
            token,
            CloudTestSupport.ACCOUNT_ID,
            "lec-cloud-miner",
            mapOf("MINER_SECRET_SEED" to "aabbccdd"),
        )
        val call = fake.calls.last()
        assertEquals("PATCH", call.method)
        assertTrue(call.url.endsWith("/accounts/${CloudTestSupport.ACCOUNT_ID}/workers/scripts/lec-cloud-miner/secrets-bulk"))
        val json = CloudTestSupport.parseJsonBody(call) as JsonVal.Obj
        val secrets = json.fieldOrNull("secrets") as JsonVal.Obj
        val seed = secrets.fieldOrNull("MINER_SECRET_SEED") as JsonVal.Obj
        assertEquals("MINER_SECRET_SEED", seed.strOrNull("name"))
        assertEquals("aabbccdd", seed.strOrNull("text"))
        assertEquals("secret_text", seed.strOrNull("type"))
        assertNotNull(json.fieldOrNull("version_tags"))
        assertTrue(call.body!!.isNotEmpty())
    }

    @Test
    fun putSchedulesSendsCronArrayAndEmptyArrayForPause() {
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.cfOk("[]") }
        val cfApi = api(fake)
        cfApi.putSchedules(token, CloudTestSupport.ACCOUNT_ID, "lec-cloud-miner", listOf("* * * * *"))
        assertEquals("PUT", fake.calls.last().method)
        assertTrue(fake.calls.last().url.endsWith("/scripts/lec-cloud-miner/schedules"))
        assertEquals("[{\"cron\":\"* * * * *\"}]", CloudTestSupport.bodyText(fake.calls.last()))
        cfApi.putSchedules(token, CloudTestSupport.ACCOUNT_ID, "lec-cloud-miner", emptyList())
        assertEquals("[]", CloudTestSupport.bodyText(fake.calls.last()))
        try {
            cfApi.putSchedules(token, CloudTestSupport.ACCOUNT_ID, "lec-cloud-miner", listOf("not a cron"))
            throw AssertionError("expected failure")
        } catch (_: IllegalArgumentException) {
        }
    }

    @Test
    fun rateLimited429RetriesWithExponentialBackoff() {
        var count = 0
        val fake = CloudTestSupport.FakeTransport {
            count++
            if (count <= 2) CloudTestSupport.cfErr(429, 10000, "too many changes") else CloudTestSupport.cfOk("{\"id\":\"tok-1\",\"status\":\"active\"}")
        }
        val v = api(fake).verifyToken(token)
        assertEquals("active", v.status)
        assertEquals(listOf(2_000L, 4_000L), sleeps)
        assertEquals(3, fake.calls.size)
    }

    @Test
    fun fiveXxRetriesOnce() {
        var count = 0
        val fake = CloudTestSupport.FakeTransport {
            count++
            if (count == 1) CloudTestSupport.cfErr(502, 0, "bad gateway") else CloudTestSupport.cfOk("{\"id\":\"tok-1\",\"status\":\"active\"}")
        }
        api(fake).verifyToken(token)
        assertEquals(2, fake.calls.size)
        assertEquals(listOf(1_000L), sleeps)
    }

    @Test
    fun migrations412Code10079MapsToE0702WithOldTagMessage() {
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.cfErr(412, 10079, "Invalid old tag")
        }
        val e = failing(CloudErrorCodes.E_0702) {
            api(fake).listScripts(token, CloudTestSupport.ACCOUNT_ID)
        }
        assertTrue(e.message!!.contains("old_tag"))
    }

    @Test
    fun deleteScriptTreats404AsAlreadyDeleted() {
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.cfErr(404, 10007, "not found") }
        api(fake).deleteScript(token, CloudTestSupport.ACCOUNT_ID, "lec-node")
        assertEquals("DELETE", fake.calls.last().method)
    }

    @Test
    fun getSubdomainReturnsNullOn404AndValueOtherwise() {
        val fake = CloudTestSupport.FakeTransport { call ->
            if (call.method == "GET") {
                if (call.url.endsWith("/subdomain")) CloudTestSupport.cfErr(404, 10007, "no subdomain")
                else CloudTestSupport.cfOk("{\"subdomain\":\"lec-abcd\"}")
            } else {
                CloudTestSupport.cfOk("{\"subdomain\":\"lec-abcd\"}")
            }
        }
        val cfApi = api(fake)
        assertNull(cfApi.getSubdomain(token, CloudTestSupport.ACCOUNT_ID))
        assertEquals("lec-abcd", cfApi.createSubdomain(token, CloudTestSupport.ACCOUNT_ID, "lec-abcd"))
    }

    @Test
    fun createSubdomainConflictSurfaces409ForRetryLogic() {
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.cfErr(409, 10004, "subdomain already exists") }
        val e = failing(CloudErrorCodes.E_0706) {
            api(fake).createSubdomain(token, CloudTestSupport.ACCOUNT_ID, "lec-abcd")
        }
        assertEquals(409, e.httpStatus)
    }

    @Test
    fun enableSubdomainAndListScripts() {
        val fake = CloudTestSupport.FakeTransport { call ->
            if (call.url.endsWith("/workers/scripts")) {
                CloudTestSupport.cfOk("[{\"id\":\"lec-node\"},{\"id\":\"lec-cloud-miner\"}]")
            } else {
                CloudTestSupport.cfOk("{}")
            }
        }
        val cfApi = api(fake)
        cfApi.enableSubdomain(token, CloudTestSupport.ACCOUNT_ID, "lec-node")
        val call = fake.calls.last()
        assertEquals("POST", call.method)
        assertTrue(call.url.endsWith("/scripts/lec-node/subdomain"))
        assertEquals("{\"enabled\":true,\"previews_enabled\":false}", CloudTestSupport.bodyText(call))
        assertEquals(listOf("lec-node", "lec-cloud-miner"), cfApi.listScripts(token, CloudTestSupport.ACCOUNT_ID))
    }

    @Test
    fun errorMessagesNeverContainRawServerTokenEcho() {
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.cfErr(401, 10000, "Invalid token Bearer cf_LEAKEDVALUE123456")
        }
        val e = failing(CloudErrorCodes.E_0701) { api(fake).listAccounts(token) }
        assertFalse(e.message!!.contains("cf_LEAKEDVALUE123456"))
    }

    @Test
    fun accountOwnedTokenFallsBackToAccountEndpointAndSanitizesAccountId() {
        var userCalls = 0
        var accountCalls = 0
        val fake = CloudTestSupport.FakeTransport { call ->
            when {
                call.url.endsWith("/user/tokens/verify") -> {
                    userCalls++
                    CloudTestSupport.cfErr(401, 1000, "Invalid API Token")
                }
                call.url.endsWith("/accounts/${CloudTestSupport.ACCOUNT_ID}/tokens/verify") -> {
                    accountCalls++
                    CloudTestSupport.cfOk("{\"id\":\"accttok12345678\",\"status\":\"active\"}")
                }
                else -> CloudTestSupport.cfErr(404, 10007, "unexpected")
            }
        }
        // Uppercase + bidi mark + NBSP around the Account ID must still work.
        val dirtyAccount = "\u200F ${CloudTestSupport.ACCOUNT_ID.uppercase()} \u00A0"
        val v = api(fake).verifyToken(token, dirtyAccount)
        assertEquals("accttok12345678", v.id)
        assertEquals("active", v.status)
        assertEquals(1, userCalls)
        assertEquals(1, accountCalls)
        assertEquals(
            "https://api.cloudflare.com/client/v4/accounts/${CloudTestSupport.ACCOUNT_ID}/tokens/verify",
            fake.calls.last().url,
        )
    }

    @Test
    fun accountOwnedTokenWithoutAccountIdReturnsActionableMessage() {
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.cfErr(401, 1000, "Invalid API Token") }
        val e = failing(CloudErrorCodes.E_0701) { api(fake).verifyToken(token) }
        assertEquals(1000, e.apiCode)
        assertTrue(e.message!!.contains("Account-owned"))
        assertTrue(e.message!!.contains("Account ID"))
        assertTrue(e.message!!.contains("Global API Key"))
        assertTrue(e.message!!.contains("My Profile"))
        assertEquals(1, fake.calls.size)
    }

    @Test
    fun accountOwnedFallbackFailsWithAccountMismatchGuidance() {
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.cfErr(401, 1000, "Invalid API Token") }
        val e = failing(CloudErrorCodes.E_0701) { api(fake).verifyToken(token, CloudTestSupport.ACCOUNT_ID) }
        assertEquals(2, fake.calls.size)
        assertTrue(fake.calls[1].url.endsWith("/accounts/${CloudTestSupport.ACCOUNT_ID}/tokens/verify"))
        assertTrue(e.message!!.contains("Account ID"))
        assertTrue(e.message!!.contains("User API"))
    }

    @Test
    fun sanitizesTokenBearerPrefixWhitespaceNbspNewlinesAndInvisibleRtl() {
        val dirty = " \u200F\"Bearer\u00A0 cf_TESTTOKEN_1234567890\r\n\u202E\uFEFF\" ".toCharArray()
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.cfOk("{\"id\":\"tok-12345678\",\"status\":\"active\"}")
        }
        val v = api(fake).verifyToken(dirty)
        assertEquals("active", v.status)
        assertEquals(1, fake.calls.size)
        assertEquals("cf_TESTTOKEN_1234567890", fake.calls.last().authUsed)
        assertEquals("https://api.cloudflare.com/client/v4/user/tokens/verify", fake.calls.last().url)
    }

    @Test
    fun globalApiKeyIsRejectedLocallyWithBilingualCreateTokenGuidance() {
        val globalKey = "0123456789abcdef0123456789abcdef01234"
        assertEquals(37, globalKey.length)
        val fake = CloudTestSupport.FakeTransport { throw AssertionError("no network call expected") }
        val e = failing(CloudErrorCodes.E_0701) { api(fake).verifyToken(globalKey.toCharArray()) }
        assertTrue(fake.calls.isEmpty())
        val msg = e.message!!
        assertTrue(msg.contains("Global API Key"))
        assertTrue(msg.contains("My Profile"))
        assertTrue(msg.contains("API Tokens"))
        assertTrue(msg.contains("Create Token"))
        assertTrue(msg.contains("نه API Token"))
    }

    @Test
    fun accountIdPastedIntoTokenFieldIsRejectedWithClearMessage() {
        val fake = CloudTestSupport.FakeTransport { throw AssertionError("no network call expected") }
        val e = failing(CloudErrorCodes.E_0701) { api(fake).verifyToken(CloudTestSupport.ACCOUNT_ID.toCharArray()) }
        assertTrue(fake.calls.isEmpty())
        assertTrue(e.message!!.contains("Account ID"))
        assertTrue(e.message!!.contains("API Tokens"))
    }

    @Test
    fun getAccountNormalizesUppercaseAndInvisibleAccountId() {
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.cfOk("{\"id\":\"${CloudTestSupport.ACCOUNT_ID}\",\"name\":\"acc\"}")
        }
        val acct = api(fake).getAccount(token, "\u200F ${CloudTestSupport.ACCOUNT_ID.uppercase()} \u00A0")
        assertEquals(CloudTestSupport.ACCOUNT_ID, acct.id)
        assertEquals("acc", acct.name)
        assertTrue(fake.calls.last().url.endsWith("/accounts/${CloudTestSupport.ACCOUNT_ID}"))
    }

    @Test
    fun cloudCredentialSanitizerHandlesAllPastedNoiseAndLowercasesIds() {
        assertEquals(
            "cf_TOKEN-123_abc",
            CloudCredentialSanitizer.sanitizeToken(" \u200F\"Bearer\u00A0 cf_TOKEN-123_abc \r\n\u202E\uFEFF\" "),
        )
        assertEquals(
            CloudTestSupport.ACCOUNT_ID,
            CloudCredentialSanitizer.sanitizeAccountId("\u200F ${CloudTestSupport.ACCOUNT_ID.uppercase()} \u00A0"),
        )
        assertEquals(
            "abcdefghij0123456789",
            CloudCredentialSanitizer.sanitizeProjectRef(" ABCDEFGHIJ0123456789\u200B "),
        )
        assertTrue(CloudCredentialSanitizer.isGlobalApiKey("0123456789abcdef0123456789abcdef01234"))
        assertFalse(CloudCredentialSanitizer.isGlobalApiKey("cf_TESTTOKEN_1234567890"))
        assertTrue(CloudCredentialSanitizer.isAccountOwnedToken("cfat_abc123"))
        assertFalse(CloudCredentialSanitizer.isAccountOwnedToken("cfut_user123"))
    }
}
