package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.CloudApiException
import com.lemonz.cloudminer.core.CloudApiTransport
import com.lemonz.cloudminer.core.CloudErrorCodes
import com.lemonz.cloudminer.core.JsonVal
import com.lemonz.cloudminer.core.SupabaseApi
import com.lemonz.cloudminer.core.fieldOrNull
import com.lemonz.cloudminer.core.strOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SupabaseApiTest {
    private val token get() = "sbp_fc_SCOPEDTOKEN123456".toCharArray()
    private val sleeps = ArrayList<Long>()

    private fun api(fake: CloudTestSupport.FakeTransport): SupabaseApi =
        SupabaseApi(CloudApiTransport(fake), sleep = { sleeps.add(it) }, clock = { 1_000L })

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
    fun detectsScopedVsLegacyTokenPrefix() {
        val sbApi = api(CloudTestSupport.FakeTransport { CloudTestSupport.json(200, "[]") })
        assertEquals(SupabaseApi.TokenScope.SCOPED, sbApi.detectTokenScope("sbp_fc_ABCDEF123".toCharArray()))
        assertEquals(SupabaseApi.TokenScope.LEGACY_FULL_ACCOUNT, sbApi.detectTokenScope("sbp_ABCDEF123".toCharArray()))
        assertEquals(SupabaseApi.TokenScope.UNKNOWN, sbApi.detectTokenScope("xyz_123".toCharArray()))
        assertEquals(SupabaseApi.TokenScope.UNKNOWN, sbApi.detectTokenScope("sbp".toCharArray()))
    }

    @Test
    fun listProjectsParsesProjects() {
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.json(
                200,
                "[{\"ref\":\"${CloudTestSupport.PROJECT_REF}\",\"name\":\"lec-archive\",\"organization_slug\":\"org1\"," +
                    "\"region\":\"us-east-1\",\"status\":\"ACTIVE_HEALTHY\",\"database\":{\"host\":\"db.supabase.co\",\"version\":\"15\"}}]",
            )
        }
        val projects = api(fake).listProjects(token)
        assertEquals(1, projects.size)
        assertEquals(CloudTestSupport.PROJECT_REF, projects[0].ref)
        assertEquals("ACTIVE_HEALTHY", projects[0].status)
        assertEquals("us-east-1", projects[0].region)
        assertEquals("https://api.supabase.com/v1/projects", fake.calls.last().url)
    }

    @Test
    fun invalidProjectRefIsRejectedBeforeAnyRequest() {
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.json(200, "{}") }
        failing(CloudErrorCodes.E_0701) { api(fake).getProject(token, "../../etc/passwd") }
        failing(CloudErrorCodes.E_0701) { api(fake).verifyStorageContract(token, "UPPERCASE") }
        assertTrue(fake.calls.isEmpty())
    }

    @Test
    fun unauthorizedTokenMapsToE0701() {
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.json(401, "{\"message\":\"Unauthorized\"}")
        }
        failing(CloudErrorCodes.E_0701) { api(fake).listProjects(token) }
    }

    @Test
    fun storageContractAllOkPasses() {
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.json(
                201,
                "[{\"check_name\":\"schema_version_1\",\"ok\":true,\"detail\":\"version=1\"}," +
                    "{\"check_name\":\"table_epochs\",\"ok\":true,\"detail\":\"epochs\"}]",
            )
        }
        val check = api(fake).verifyStorageContract(token, CloudTestSupport.PROJECT_REF)
        assertTrue(check.ok)
        assertEquals(2, check.rows.size)
        val body = CloudTestSupport.bodyText(fake.calls.last())
        assertTrue(body.contains("lec_storage_contract_check()"))
        assertTrue(fake.calls.last().url.endsWith("/projects/${CloudTestSupport.PROJECT_REF}/database/query"))
    }

    @Test
    fun storageContractFailureThrowsE0702() {
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.json(
                201,
                "[{\"check_name\":\"schema_version_1\",\"ok\":true,\"detail\":\"version=1\"}," +
                    "{\"check_name\":\"rpc_anon_no_execute\",\"ok\":false,\"detail\":\"anon can execute\"}]",
            )
        }
        val e = failing(CloudErrorCodes.E_0702) {
            api(fake).verifyStorageContract(token, CloudTestSupport.PROJECT_REF)
        }
        assertTrue(e.message!!.contains("rpc_anon_no_execute"))
        assertTrue(e.retryable)
    }

    @Test
    fun emptyContractRowsFailE0702() {
        val fake = CloudTestSupport.FakeTransport { CloudTestSupport.json(201, "[]") }
        failing(CloudErrorCodes.E_0702) { api(fake).verifyStorageContract(token, CloudTestSupport.PROJECT_REF) }
    }

    @Test
    fun sqlErrorMapsToE0702AndAlreadyExistsIsFlagged() {
        val fake = CloudTestSupport.FakeTransport { call ->
            if (CloudTestSupport.bodyText(call).contains("exists_already")) {
                CloudTestSupport.json(400, "{\"message\":\"relation \\\"epochs\\\" already exists\"}")
            } else {
                CloudTestSupport.json(400, "{\"message\":\"syntax error at or near\"}")
            }
        }
        val sbApi = api(fake)
        val plain = failing(CloudErrorCodes.E_0702) { sbApi.runQuery(token, CloudTestSupport.PROJECT_REF, "SELECT broken") }
        assertFalse(plain.sqlAlreadyExists)
        assertFalse(plain.retryable)
        val e = failing(CloudErrorCodes.E_0702) { sbApi.runQuery(token, CloudTestSupport.PROJECT_REF, "exists_already") }
        assertTrue(e.sqlAlreadyExists)
    }

    @Test
    fun fetchServiceRoleKeyFindsLegacyAndSecretShapesAndZeroizesBody() {
        val bodyArray = (
            "[{\"name\":\"anon\",\"type\":\"legacy\",\"api_key\":\"anon-key\"}," +
                "{\"name\":\"service_role\",\"type\":\"legacy\",\"api_key\":\"service-role-secret-legacy\"}," +
                "{\"name\":\"default\",\"type\":\"secret\",\"api_key\":\"secret-key-2\",\"secret_jwt_template\":{\"role\":\"service_role\"}}]"
            ).toByteArray()
        val resp = com.lemonz.cloudminer.core.HttpResponse(200, emptyMap(), bodyArray)
        val fake = CloudTestSupport.FakeTransport { resp }
        val key = api(fake).fetchServiceRoleKey(token, CloudTestSupport.PROJECT_REF)
        assertEquals("service-role-secret-legacy", String(key))
        assertTrue(fake.calls.last().url.endsWith("/projects/${CloudTestSupport.PROJECT_REF}/api-keys?reveal=true"))
        assertTrue(bodyArray.all { it == 0.toByte() })
        key.fill('\u0000')

        // modern shape only
        val modern = CloudTestSupport.FakeTransport {
            CloudTestSupport.json(
                200,
                "[{\"name\":\"default\",\"type\":\"secret\",\"api_key\":\"secret-key-2\"," +
                    "\"secret_jwt_template\":{\"role\":\"service_role\"}}]",
            )
        }
        val key2 = api(modern).fetchServiceRoleKey(token, CloudTestSupport.PROJECT_REF)
        assertEquals("secret-key-2", String(key2))
    }

    @Test
    fun fetchServiceRoleKeyMissingThrowsE0701() {
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.json(200, "[{\"name\":\"anon\",\"type\":\"legacy\",\"api_key\":\"anon-key\"}]")
        }
        failing(CloudErrorCodes.E_0701) { api(fake).fetchServiceRoleKey(token, CloudTestSupport.PROJECT_REF) }
    }

    @Test
    fun createProjectValidatesAndZeroizesDbPass() {
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.json(201, "{\"ref\":\"${CloudTestSupport.PROJECT_REF}\"}")
        }
        val dbPass = "supersecretpassword1234".toCharArray()
        val ref = api(fake).createProject(token, "my-org", "lec-archive-abcd", dbPass, "us-east-1")
        assertEquals(CloudTestSupport.PROJECT_REF, ref)
        assertTrue(dbPass.all { it == '\u0000' })
        val json = CloudTestSupport.parseJsonBody(fake.calls.last()) as JsonVal.Obj
        assertEquals("my-org", json.strOrNull("organization_slug"))
        assertEquals("lec-archive-abcd", json.strOrNull("name"))
        val region = json.fieldOrNull("region_selection") as JsonVal.Obj
        assertEquals("specific", region.strOrNull("type"))
        assertEquals("us-east-1", region.strOrNull("code"))
        try {
            api(fake).createProject(token, "org", "bad-name", "supersecretpassword1234".toCharArray(), "us-east-1")
            throw AssertionError("expected failure")
        } catch (_: IllegalArgumentException) {
        }
    }

    @Test
    fun pollProjectActivePollsUntilHealthy() {
        var calls = 0
        val fake = CloudTestSupport.FakeTransport {
            calls++
            val status = if (calls < 3) "INACTIVE" else "ACTIVE_HEALTHY"
            CloudTestSupport.json(200, "{\"ref\":\"${CloudTestSupport.PROJECT_REF}\",\"name\":\"p\",\"status\":\"$status\"}")
        }
        val p = api(fake).pollProjectActive(token, CloudTestSupport.PROJECT_REF, timeoutMs = 10_000L, intervalMs = 0L)
        assertEquals("ACTIVE_HEALTHY", p.status)
    }

    @Test
    fun pollProjectActiveTimesOutRetryable() {
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.json(200, "{\"ref\":\"${CloudTestSupport.PROJECT_REF}\",\"name\":\"p\",\"status\":\"INACTIVE\"}")
        }
        val e = failing(CloudErrorCodes.E_0706) {
            api(fake).pollProjectActive(token, CloudTestSupport.PROJECT_REF, timeoutMs = 0L, intervalMs = 0L)
        }
        assertTrue(e.retryable)
    }

    @Test
    fun contractRowsEvaluatorIsStrict() {
        val sbApi = api(CloudTestSupport.FakeTransport { CloudTestSupport.json(200, "[]") })
        val rows = JsonVal.parse("[{\"check_name\":\"a\",\"ok\":true},{\"check_name\":\"b\",\"ok\":false}]")
        val check = sbApi.verifyContractRows(rows)
        assertFalse(check.ok)
        assertEquals(listOf("b"), check.failedChecks)
        assertFalse(sbApi.verifyContractRows(JsonVal.parse("[]")).ok)
        assertNotNull(sbApi.verifyContractRows(JsonVal.parse("[{\"check_name\":\"a\",\"ok\":true}]")).rows)
    }

    @Test
    fun apiKeyMetadataNeverIncludesKeyMaterial() {
        val fake = CloudTestSupport.FakeTransport {
            CloudTestSupport.json(200, "[{\"name\":\"service_role\",\"type\":\"legacy\",\"api_key\":\"should-not-leak\"}]")
        }
        val metas = api(fake).listApiKeyMeta(token, CloudTestSupport.PROJECT_REF)
        assertEquals(1, metas.size)
        assertEquals("service_role", metas[0].name)
        assertEquals("legacy", metas[0].type)
    }
}
