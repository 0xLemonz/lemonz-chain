package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.ArchiveChoice
import com.lemonz.cloudminer.core.CloudApiTransport
import com.lemonz.cloudminer.core.CloudErrorCodes
import com.lemonz.cloudminer.core.CloudRole
import com.lemonz.cloudminer.core.CloudflareApi
import com.lemonz.cloudminer.core.DeployContext
import com.lemonz.cloudminer.core.DeployPlan
import com.lemonz.cloudminer.core.DeployRecord
import com.lemonz.cloudminer.core.DeployService
import com.lemonz.cloudminer.core.DeployStep
import com.lemonz.cloudminer.core.JsonVal
import com.lemonz.cloudminer.core.ShieldedAddressValidator
import com.lemonz.cloudminer.core.StepState
import com.lemonz.cloudminer.core.SupabaseApi
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

class DeployServiceTest {
    private class Harness(
        val fixture: CloudTestSupport.BundleFixture = CloudTestSupport.BundleFixture(),
        var contractOk: Boolean = true,
        var projectStatus: String = "ACTIVE_HEALTHY",
        var healthGenesis: String = CloudTestSupport.GENESIS,
        var healthStatus: Int = 200,
        var uploadStatus: Int = 200,
        var subdomainExisting: String? = null,
        var subdomainConflicts: Int = 0,
        var accounts403: Boolean = false,
        var tokenStatus: String = "active",
        var throwOnVerify: Boolean = false,
        var migrationAlreadyApplied: Boolean = false,
        var accountOwnedToken: Boolean = false,
        var getAccount403: Boolean = false,
    ) {
        val sleeps = ArrayList<Long>()
        var createSubdomainCalls = 0
        var migrationRejected = false
        val fake = CloudTestSupport.FakeTransport { call -> route(call) }
        val transport = CloudApiTransport(fake)
        val cf = CloudflareApi(transport, sleep = { sleeps.add(it) }, clock = { 5_000L })
        val sb = SupabaseApi(transport, sleep = { sleeps.add(it) }, clock = { 5_000L })
        val service = DeployService(
            cf = cf,
            sb = sb,
            bundle = fixture.bundle,
            probeTransport = transport,
            random = SecureRandom().apply { setSeed(42L) },
            clock = { 5_000L },
            sleep = { sleeps.add(it) },
            verifyPollAttempts = 2,
            verifyPollIntervalMs = 0L,
        )

        fun callsTo(fragment: String): List<CloudTestSupport.RecordedCall> =
            fake.calls.filter { it.url.contains(fragment) }

        private fun route(call: CloudTestSupport.RecordedCall): com.lemonz.cloudminer.core.HttpResponse {
            val url = call.url
            val body = call.body?.let { String(it, Charsets.UTF_8) } ?: ""
            if (url.contains("api.cloudflare.com")) {
                return when {
                    url.endsWith("/user/tokens/verify") -> {
                        if (throwOnVerify) throw java.io.IOException("tls down")
                        if (accountOwnedToken) CloudTestSupport.cfErr(401, 1000, "Invalid API Token")
                        else CloudTestSupport.cfOk("{\"id\":\"tok-12345678\",\"status\":\"$tokenStatus\"}")
                    }
                    url.endsWith("/accounts/${CloudTestSupport.ACCOUNT_ID}/tokens/verify") ->
                        if (accountOwnedToken) CloudTestSupport.cfOk("{\"id\":\"accttok12345678\",\"status\":\"active\"}")
                        else CloudTestSupport.cfErr(401, 1000, "Invalid API Token")
                    url.contains("/accounts?per_page=") -> {
                        if (accounts403) CloudTestSupport.cfErr(403, 10000, "Authentication error")
                        else CloudTestSupport.cfOk("[{\"id\":\"${CloudTestSupport.ACCOUNT_ID}\",\"name\":\"dedicated\"}]")
                    }
                    url.endsWith("/accounts/${CloudTestSupport.ACCOUNT_ID}") -> {
                        if (getAccount403) CloudTestSupport.cfErr(403, 10000, "Authentication error")
                        else CloudTestSupport.cfOk("{\"id\":\"${CloudTestSupport.ACCOUNT_ID}\",\"name\":\"dedicated\"}")
                    }
                    url.endsWith("/workers/subdomain") -> {
                        if (call.method == "GET") {
                            val sub = subdomainExisting
                            if (sub != null) CloudTestSupport.cfOk("{\"subdomain\":\"$sub\"}")
                            else CloudTestSupport.cfErr(404, 10007, "not found")
                        } else {
                            createSubdomainCalls++
                            if (createSubdomainCalls <= subdomainConflicts) {
                                CloudTestSupport.cfErr(409, 10004, "subdomain already exists")
                            } else {
                                val m = Regex("\"subdomain\":\"([^\"]+)\"").find(body)?.groupValues?.get(1) ?: "lec-abcd"
                                subdomainExisting = m
                                CloudTestSupport.cfOk("{\"subdomain\":\"$m\"}")
                            }
                        }
                    }
                    url.contains("/secrets-bulk") -> CloudTestSupport.cfOk("{}")
                    url.endsWith("/subdomain") && call.method == "POST" -> CloudTestSupport.cfOk("{}")
                    url.endsWith("/schedules") && call.method == "PUT" -> CloudTestSupport.cfOk("[]")
                    url.endsWith("/schedules") -> CloudTestSupport.cfOk("[]")
                    url.contains("/workers/scripts/") && call.method == "PUT" -> {
                        if (migrationAlreadyApplied && !migrationRejected && body.contains("\"migrations\"")) {
                            migrationRejected = true
                            CloudTestSupport.cfErr(412, 10079, "Invalid migrations: tag already applied")
                        } else if (uploadStatus != 200) CloudTestSupport.cfErr(uploadStatus, 0, "upload rejected")
                        else CloudTestSupport.cfOk("{\"id\":\"script\",\"etag\":\"etag-1\"}")
                    }
                    call.method == "DELETE" -> CloudTestSupport.cfOk("{}")
                    else -> CloudTestSupport.cfErr(404, 10007, "not found")
                }
            }
            if (url.contains("api.supabase.com")) {
                return when {
                    url.contains("/database/query") && body.contains("lec_storage_contract_check") -> {
                        if (contractOk) {
                            CloudTestSupport.json(201, "[{\"check_name\":\"schema_version_1\",\"ok\":true}]")
                        } else {
                            CloudTestSupport.json(
                                201,
                                "[{\"check_name\":\"schema_version_1\",\"ok\":false,\"detail\":\"missing\"}]",
                            )
                        }
                    }
                    url.contains("/database/query") -> CloudTestSupport.json(201, "[]")
                    url.contains("/api-keys?reveal=true") ->
                        CloudTestSupport.json(
                            200,
                            "[{\"name\":\"service_role\",\"type\":\"legacy\",\"api_key\":\"service-role-key-xyz\"}]",
                        )
                    url.endsWith("/projects/${CloudTestSupport.PROJECT_REF}") ->
                        CloudTestSupport.json(
                            200,
                            "{\"ref\":\"${CloudTestSupport.PROJECT_REF}\",\"name\":\"lec-archive\",\"status\":\"$projectStatus\"}",
                        )
                    else -> CloudTestSupport.json(404, "{\"message\":\"not found\"}")
                }
            }
            if (url.contains(".workers.dev")) {
                return when {
                    url.endsWith("/health") -> {
                        if (healthStatus != 200) {
                            CloudTestSupport.json(healthStatus, "{\"error\":{\"lec_code\":\"E-1102\"}}")
                        } else {
                            CloudTestSupport.json(
                                200,
                                "{\"ok\":true,\"genesis_hash\":\"$healthGenesis\"," +
                                    "\"pvk_sha256\":\"${CloudTestSupport.PVK}\",\"circuit_version\":3}",
                            )
                        }
                    }
                    url.endsWith("/v1/status") -> CloudTestSupport.json(
                        200,
                        "{\"ok\":true,\"height\":7,\"finalized_height\":6,\"genesis_hash\":\"$healthGenesis\"," +
                            "\"pvk_sha256\":\"${CloudTestSupport.PVK}\",\"circuit_version\":3}",
                    )
                    url.endsWith("/status") -> CloudTestSupport.json(
                        200,
                        "{\"ok\":true,\"regime\":\"cron\",\"hashes_per_invocation\":96,\"cpu_guard_ms\":6,\"pins_match\":true}",
                    )
                    else -> CloudTestSupport.json(404, "{}")
                }
            }
            return CloudTestSupport.json(404, "{}")
        }

        fun context(
            role: CloudRole,
            archive: ArchiveChoice = ArchiveChoice.PURE_CF,
            alarmBoost: Boolean = false,
            manualAccountId: String? = null,
            accountId: String = "",
        ): DeployContext = DeployContext(
            role = role,
            archive = archive,
            cfToken = "cf_DEPLOY_TOKEN_123456".toCharArray(),
            sbToken = if (archive == ArchiveChoice.SUPABASE) "sbp_fc_SB_TOKEN_123456".toCharArray() else null,
            accountId = accountId,
            manualAccountId = manualAccountId,
            supabaseProjectRef = if (archive == ArchiveChoice.SUPABASE) CloudTestSupport.PROJECT_REF else null,
            payoutAddress = CloudTestSupport.DEVNET_ZU,
            alarmBoost = alarmBoost,
            network = ShieldedAddressValidator.LecNetwork.DEVNET,
        )
    }

    private fun runAll(h: Harness, plan: DeployPlan, ctx: DeployContext, record: DeployRecord? = null): DeployRecord {
        val updates = ArrayList<Pair<Int, StepState>>()
        return h.service.runAll(
            plan,
            ctx,
            record ?: DeployRecord.empty(plan, 5_000L),
            onStep = { i, s -> updates.add(i to s) },
        )
    }

    @Test
    fun minerPathCompletesAllSixStepsAndZeroizesSecrets() {
        val h = Harness()
        val plan = DeployPlan.forRole(CloudRole.MINER, ArchiveChoice.PURE_CF)
        val ctx = h.context(CloudRole.MINER)
        val rec = runAll(h, plan, ctx)
        assertTrue(rec.completed)
        assertTrue(rec.steps.all { it.state is StepState.DONE })
        assertEquals(6, rec.steps.size)
        // zeroized in finally
        assertTrue(ctx.cfTokenZeroized)
        assertTrue(ctx.minerSecretSeed!!.all { it == 0.toByte() })
        // upload metadata never carries the raw payout address nor the seed
        val uploadCall = h.callsTo("/workers/scripts/lec-cloud-miner").first { it.method == "PUT" }
        val uploadBody = CloudTestSupport.bodyText(uploadCall)
        assertFalse(uploadBody.contains(CloudTestSupport.DEVNET_ZU))
        assertFalse(uploadBody.contains(CloudTestSupport.DEVNET_ZU.take(40)))
        assertFalse(uploadBody.contains("MINER_SECRET_SEED"))
        assertTrue(uploadBody.contains("PAYOUT_ADDR_HASH"))
        assertTrue(uploadBody.contains("CPU_GUARD_MS"))
        // secrets-bulk carries MINER_SECRET_SEED as secret_text only
        val secretsCall = h.callsTo("/secrets-bulk").single()
        val secretsJson = CloudTestSupport.parseJsonBody(secretsCall) as JsonVal.Obj
        val seed = (secretsJson.fields["secrets"] as JsonVal.Obj).fields["MINER_SECRET_SEED"] as JsonVal.Obj
        assertEquals("secret_text", (seed.fields["type"] as JsonVal.Str).value)
        assertEquals(64, (seed.fields["text"] as JsonVal.Str).value.length)
        // schedule * * * * *
        val sched = h.callsTo("/schedules").single()
        assertEquals("[{\"cron\":\"* * * * *\"}]", CloudTestSupport.bodyText(sched))
        // monitor probes are token-free
        assertTrue(h.callsTo(".workers.dev").all { it.authUsed == null })
        // miner-only deploy points at the live network's /v1/peers registry so the
        // miner actually has a signed PeerCard to mine against.
        assertTrue(uploadBody.contains(DeployService.DEFAULT_PEERS_REGISTRY_URL))
        // pins record only the deployed target.
        val pins = h.service.buildPins(ctx)
        assertEquals(null, pins.nodeUrl)
        assertTrue(pins.minerUrl!!.endsWith(".workers.dev"))
    }

    @Test
    fun nodePureCfUploadsGateWasmAndSecretsBulk() {
        val h = Harness()
        val plan = DeployPlan.forRole(CloudRole.NODE, ArchiveChoice.PURE_CF)
        val ctx = h.context(CloudRole.NODE)
        val rec = runAll(h, plan, ctx)
        assertTrue(rec.completed)
        assertFalse(plan.steps.contains(DeployStep.MIGRATE))
        val uploadCall = h.callsTo("/workers/scripts/lec-node").first { it.method == "PUT" }
        val body = CloudTestSupport.bodyText(uploadCall)
        assertTrue(body.contains("Content-Disposition: form-data; name=\"gate.wasm\"; filename=\"gate.wasm\"\r\nContent-Type: application/wasm"))
        assertTrue(body.contains("\"new_sqlite_classes\":[\"ChainDO\"]"))
        assertTrue(body.contains("\"new_tag\":\"v1\""))
        assertTrue(body.contains("\"NODE_PUBLIC_URL\""))
        assertTrue(body.contains("\"SHIELDED_ONLY_HEIGHT\""))
        val nodePins = h.service.buildPins(ctx)
        assertEquals(null, nodePins.minerUrl)
        assertTrue(nodePins.nodeUrl!!.endsWith(".workers.dev"))
        val secrets = CloudTestSupport.parseJsonBody(h.callsTo("/secrets-bulk").single()) as JsonVal.Obj
        val nodeKey = (secrets.fields["secrets"] as JsonVal.Obj).fields["NODE_KEY"] as JsonVal.Obj
        assertEquals("secret_text", (nodeKey.fields["type"] as JsonVal.Str).value)
        assertEquals(64, (nodeKey.fields["text"] as JsonVal.Str).value.length)
        assertTrue(ctx.nodeSecretSeed!!.all { it == 0.toByte() })
        assertTrue(ctx.cfTokenZeroized)
    }

    @Test
    fun nodeSupabaseRunsMigrationsContractAndInjectsServiceRole() {
        val h = Harness()
        val plan = DeployPlan.forRole(CloudRole.NODE, ArchiveChoice.SUPABASE)
        val ctx = h.context(CloudRole.NODE, ArchiveChoice.SUPABASE)
        val rec = runAll(h, plan, ctx)
        assertTrue(rec.completed)
        assertTrue(plan.steps.contains(DeployStep.MIGRATE))
        val migrate = rec.steps.first { it.step == DeployStep.MIGRATE }.state as StepState.DONE
        assertEquals(DeployService.CONTRACT_OK_DETAIL, migrate.detail)
        // migrations ran each statement + contract check
        val sqlCalls = h.callsTo("database/query")
        assertTrue(sqlCalls.size >= 3)
        assertTrue(sqlCalls.last().body!!.let { String(it).contains("lec_storage_contract_check()") })
        // service_role injected into node secrets only
        val secrets = CloudTestSupport.parseJsonBody(h.callsTo("/secrets-bulk").single()) as JsonVal.Obj
        val secretMap = secrets.fields["secrets"] as JsonVal.Obj
        val sr = secretMap.fields["SUPABASE_SERVICE_ROLE_KEY"] as JsonVal.Obj
        assertEquals("secret_text", (sr.fields["type"] as JsonVal.Str).value)
        assertEquals("service-role-key-xyz", (sr.fields["text"] as JsonVal.Str).value)
        // SUPABASE_URL binding added to metadata
        val uploadBody = CloudTestSupport.bodyText(h.callsTo("/workers/scripts/lec-node").first { it.method == "PUT" })
        assertTrue(uploadBody.contains("SUPABASE_URL"))
        assertTrue(uploadBody.contains("https://${CloudTestSupport.PROJECT_REF}.supabase.co"))
        assertFalse(uploadBody.contains("service-role-key-xyz"))
        // zeroized on success
        assertTrue(ctx.supabaseServiceRoleKey!!.all { it == '\u0000' })
        assertTrue(ctx.sbToken!!.all { it == '\u0000' })
    }

    @Test
    fun supabaseContractFailureStopsAtMigrateWithE0702AndZeroizesOnError() {
        val h = Harness(contractOk = false)
        val plan = DeployPlan.forRole(CloudRole.NODE, ArchiveChoice.SUPABASE)
        val ctx = h.context(CloudRole.NODE, ArchiveChoice.SUPABASE)
        val rec = runAll(h, plan, ctx)
        assertFalse(rec.completed)
        assertEquals(DeployStep.MIGRATE, rec.failedStep)
        val failed = rec.steps.first { it.step == DeployStep.MIGRATE }.state as StepState.FAILED
        assertEquals(CloudErrorCodes.E_0702, failed.code)
        assertTrue(failed.retryable)
        // upload never attempted
        assertTrue(h.callsTo("/workers/scripts/lec-node").none { it.method == "PUT" })
        // zeroization on error path
        assertTrue(ctx.cfTokenZeroized)
        assertTrue(ctx.sbToken!!.all { it == '\u0000' })
        assertTrue(ctx.nodeSecretSeed!!.all { it == 0.toByte() })
    }

    @Test
    fun resumesFromFirstIncompleteStepAfterFailure() {
        val h = Harness(uploadStatus = 400)
        val plan = DeployPlan.forRole(CloudRole.MINER, ArchiveChoice.PURE_CF)
        val ctx1 = h.context(CloudRole.MINER)
        val rec1 = runAll(h, plan, ctx1)
        assertFalse(rec1.completed)
        assertEquals(DeployStep.UPLOAD, rec1.failedStep)
        assertEquals(3, rec1.steps.count { it.state is StepState.DONE })
        assertEquals(1, h.callsTo("/user/tokens/verify").size)
        assertTrue(ctx1.cfTokenZeroized)

        h.uploadStatus = 200
        val ctx2 = h.context(CloudRole.MINER, accountId = CloudTestSupport.ACCOUNT_ID)
        val rec2 = runAll(h, plan, ctx2, rec1)
        assertTrue(rec2.completed)
        assertTrue(rec2.steps.all { it.state is StepState.DONE })
        // steps 1-3 were skipped on resume: token verify not called again
        assertEquals(1, h.callsTo("/user/tokens/verify").size)
        // one failed upload attempt + exactly one resumed retry (no extra uploads)
        assertEquals(2, h.callsTo("/workers/scripts/lec-cloud-miner").count { it.method == "PUT" && !it.url.endsWith("/schedules") })
    }

    @Test
    fun pinMismatchAtHealthFailsE0703NonRetryable() {
        val h = Harness(healthGenesis = "ab".repeat(32))
        val plan = DeployPlan.forRole(CloudRole.NODE, ArchiveChoice.PURE_CF)
        val rec = runAll(h, plan, h.context(CloudRole.NODE))
        assertFalse(rec.completed)
        assertEquals(DeployStep.VERIFY, rec.failedStep)
        val failed = rec.steps.last().state as StepState.FAILED
        assertEquals(CloudErrorCodes.E_0703, failed.code)
        assertFalse(failed.retryable)
    }

    @Test
    fun healthTimeoutFailsE0706Retryable() {
        val h = Harness(healthStatus = 503)
        val plan = DeployPlan.forRole(CloudRole.NODE, ArchiveChoice.PURE_CF)
        val rec = runAll(h, plan, h.context(CloudRole.NODE))
        val failed = rec.steps.last().state as StepState.FAILED
        assertEquals(CloudErrorCodes.E_0706, failed.code)
        assertTrue(failed.retryable)
    }

    @Test
    fun inactiveTokenFailsE0701AtStepOne() {
        val h = Harness(tokenStatus = "expired")
        val plan = DeployPlan.forRole(CloudRole.NODE, ArchiveChoice.PURE_CF)
        val rec = runAll(h, plan, h.context(CloudRole.NODE))
        assertEquals(DeployStep.TOKEN, rec.failedStep)
        val failed = rec.steps[0].state as StepState.FAILED
        assertEquals(CloudErrorCodes.E_0701, failed.code)
        assertFalse(failed.retryable)
    }

    @Test
    fun networkFailureMapsToE0706Retryable() {
        val h = Harness(throwOnVerify = true)
        val plan = DeployPlan.forRole(CloudRole.NODE, ArchiveChoice.PURE_CF)
        val rec = runAll(h, plan, h.context(CloudRole.NODE))
        val failed = rec.steps[0].state as StepState.FAILED
        assertEquals(CloudErrorCodes.E_0706, failed.code)
        assertTrue(failed.retryable)
    }

    @Test
    fun bundleTamperFailsE0705NonRetryable() {
        val h = Harness()
        val ctx = h.context(CloudRole.MINER)
        h.fixture.bundle.miner.files[0].bytes[0] = (h.fixture.bundle.miner.files[0].bytes[0].toInt() xor 0xFF).toByte()
        val plan = DeployPlan.forRole(CloudRole.MINER, ArchiveChoice.PURE_CF)
        val rec = runAll(h, plan, ctx)
        assertEquals(DeployStep.BUNDLE, rec.failedStep)
        val failed = rec.steps.first { it.step == DeployStep.BUNDLE }.state as StepState.FAILED
        assertEquals(CloudErrorCodes.E_0705, failed.code)
        assertFalse(failed.retryable)
        // nothing uploaded
        assertTrue(h.callsTo("/workers/scripts/").none { it.method == "PUT" })
    }

    @Test
    fun bothRoleUploadsBothScriptsAndAlarmBoostSetsMinerDoAnd059() {
        val h = Harness()
        val plan = DeployPlan.forRole(CloudRole.BOTH, ArchiveChoice.PURE_CF, alarmBoost = true)
        val ctx = h.context(CloudRole.BOTH, ArchiveChoice.PURE_CF, alarmBoost = true)
        val rec = runAll(h, plan, ctx)
        assertTrue(rec.completed)
        val uploads = h.callsTo("/workers/scripts/").filter {
            it.method == "PUT" && !it.url.endsWith("/schedules") && !it.url.contains("/subdomain")
        }
        assertEquals(2, uploads.size)
        val nodeUpload = uploads.first { it.url.endsWith("/lec-node") }
        val minerUpload = uploads.first { it.url.endsWith("/lec-cloud-miner") }
        assertTrue(CloudTestSupport.bodyText(nodeUpload).contains("0.59"))
        val minerBody = CloudTestSupport.bodyText(minerUpload)
        assertTrue(minerBody.contains("MinerDO"))
        assertTrue(minerBody.contains("MINER_DO"))
        assertTrue(minerBody.contains("ALARM_BOOST"))
        // Wave 5: both-deploy miner auto-points at the node's self-signed /v1/peers registry.
        assertTrue(minerBody.contains("PEERS_REGISTRY_URL"))
        assertTrue(minerBody.contains("/v1/peers"))
        // Wave 4/5: fresh DO ledger name lec-cloud-2, not the stale chain id.
        assertTrue(CloudTestSupport.bodyText(nodeUpload).contains("lec-cloud-2"))
        // Wave 5: NODE_SIGNING_KEY secret is provisioned alongside NODE_KEY (secret_text only).
        val nodeSecretsCall = h.callsTo("/secrets-bulk").first { it.url.contains("/lec-node/") }
        val nodeSecretsBody = CloudTestSupport.bodyText(nodeSecretsCall)
        assertTrue(nodeSecretsBody.contains("NODE_SIGNING_KEY"))
        assertTrue(nodeSecretsBody.contains("secret_text"))
        val schedules = h.callsTo("/schedules").filter { it.method == "PUT" }
        assertEquals(2, schedules.size)
        assertTrue(schedules.all { CloudTestSupport.bodyText(it) == "[{\"cron\":\"*/15 * * * *\"}]" })
        assertEquals(2, h.callsTo("/secrets-bulk").size)
        assertTrue(ctx.nodeSecretSeed!!.all { it == 0.toByte() })
        assertTrue(ctx.minerSecretSeed!!.all { it == 0.toByte() })
    }

    @Test
    fun accounts403FallsBackToManualAccountId() {
        val h = Harness(accounts403 = true)
        val plan = DeployPlan.forRole(CloudRole.NODE, ArchiveChoice.PURE_CF)
        // without manual id: fails E-0701 with manual hint
        val recNoManual = runAll(h, plan, h.context(CloudRole.NODE))
        val failed = recNoManual.steps[0].state as StepState.FAILED
        assertEquals(CloudErrorCodes.E_0701, failed.code)
        assertTrue(failed.message.contains("Account ID"))
        // with manual id: succeeds step 1
        val ctx = h.context(CloudRole.NODE, manualAccountId = CloudTestSupport.ACCOUNT_ID)
        val done = h.service.runStep(DeployStep.TOKEN, ctx)
        assertTrue(done is StepState.DONE)
        assertTrue(h.callsTo("/accounts/${CloudTestSupport.ACCOUNT_ID}").isNotEmpty())
    }

    @Test
    fun subdomainCreationRetriesConflictsUpToThree() {
        val h = Harness(subdomainConflicts = 2)
        val ctx = h.context(CloudRole.NODE)
        h.service.runStep(DeployStep.TOKEN, ctx)
        val state = h.service.runStep(DeployStep.SUBDOMAIN, ctx)
        assertTrue(state is StepState.DONE)
        assertEquals(3, h.callsTo("/workers/subdomain").count { it.method == "PUT" })
        assertNotNull(ctx.subdomain)
        assertTrue(ctx.nodeUrl!!.startsWith("https://lec-node."))
        assertTrue(ctx.nodeUrl!!.endsWith(".workers.dev"))
        ctx.close()
    }

    @Test
    fun subdomainCreationGivesUpAfterThreeConflicts() {
        val h = Harness(subdomainConflicts = 5)
        val ctx = h.context(CloudRole.NODE)
        h.service.runStep(DeployStep.TOKEN, ctx)
        val state = h.service.runStep(DeployStep.SUBDOMAIN, ctx)
        assertTrue(state is StepState.FAILED)
        assertEquals(CloudErrorCodes.E_0706, (state as StepState.FAILED).code)
        assertTrue(state.retryable)
        ctx.close()
    }

    @Test
    fun invalidPayoutAddressFailsAtBundleStepRetryable() {
        val h = Harness()
        val ctx = h.context(CloudRole.MINER)
        ctx.payoutAddress = "tu1q9zqz2cqexwc764ky7p0pds4e2vgw40ux4tcmxr"
        val plan = DeployPlan.forRole(CloudRole.MINER, ArchiveChoice.PURE_CF)
        val rec = runAll(h, plan, ctx)
        assertEquals(DeployStep.BUNDLE, rec.failedStep)
        val failed = rec.steps.first { it.step == DeployStep.BUNDLE }.state as StepState.FAILED
        assertTrue(failed.retryable)
        assertTrue(failed.code.startsWith("E-"))
        assertFalse(failed.code == CloudErrorCodes.E_0705)
    }

    @Test
    fun rerunAfterMigrationTagAppliedRetriesUploadWithoutMigrations() {
        val h = Harness(migrationAlreadyApplied = true)
        val plan = DeployPlan.forRole(CloudRole.NODE, ArchiveChoice.PURE_CF)
        val rec = runAll(h, plan, h.context(CloudRole.NODE))
        assertTrue(rec.completed)
        val uploads = h.callsTo("/workers/scripts/lec-node").filter { it.method == "PUT" && !it.url.endsWith("/schedules") }
        assertEquals(2, uploads.size)
        assertTrue(CloudTestSupport.bodyText(uploads[0]).contains("\"migrations\""))
        assertFalse(CloudTestSupport.bodyText(uploads[1]).contains("\"migrations\""))
        assertTrue(CloudTestSupport.bodyText(uploads[1]).contains("\"bindings\""))
    }

    @Test
    fun accountOwnedTokenVerifiesViaAccountEndpointDuringDeploy() {
        val h = Harness(accountOwnedToken = true)
        val plan = DeployPlan.forRole(CloudRole.MINER, ArchiveChoice.PURE_CF)
        val ctx = h.context(CloudRole.MINER, accountId = CloudTestSupport.ACCOUNT_ID)
        val rec = runAll(h, plan, ctx)
        assertTrue(rec.completed)
        assertEquals(
            1,
            h.callsTo("/accounts/${CloudTestSupport.ACCOUNT_ID}/tokens/verify").size,
        )
        assertTrue(ctx.cfTokenZeroized)
    }

    @Test
    fun tokenStepToleratesMissingAccountReadPermissionWithKnownAccountId() {
        val h = Harness(getAccount403 = true)
        val plan = DeployPlan.forRole(CloudRole.MINER, ArchiveChoice.PURE_CF)
        val ctx = h.context(CloudRole.MINER, accountId = CloudTestSupport.ACCOUNT_ID)
        val rec = runAll(h, plan, ctx)
        assertTrue(rec.completed)
        // 403 on GET /accounts/{id} is informational only; the deploy still proceeds.
        assertTrue(rec.steps.all { it.state is StepState.DONE })
    }

    @Test
    fun mapExceptionMapsAllCodesSafely() {
        val h = Harness()
        assertEquals(CloudErrorCodes.E_0701, h.service.mapException(com.lemonz.cloudminer.core.CloudApiException(CloudErrorCodes.E_0701, "x")).code)
        val e = h.service.mapException(com.lemonz.cloudminer.core.CloudApiException(CloudErrorCodes.E_0706, "Bearer cf_SECRET123456"))
        assertEquals(CloudErrorCodes.E_0706, e.code)
        assertFalse(e.message.contains("cf_SECRET123456"))
        assertEquals(CloudErrorCodes.E_0706, h.service.mapException(IllegalStateException("boom")).code)
    }
}
