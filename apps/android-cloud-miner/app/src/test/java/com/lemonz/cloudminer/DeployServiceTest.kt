package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.ArchiveChoice
import com.lemonz.cloudminer.core.CloudApiTransport
import com.lemonz.cloudminer.core.CloudErrorCodes
import com.lemonz.cloudminer.core.CloudEvent
import com.lemonz.cloudminer.core.CloudProvider
import com.lemonz.cloudminer.core.CloudRole
import com.lemonz.cloudminer.core.CloudStage
import com.lemonz.cloudminer.core.CloudflareApi
import com.lemonz.cloudminer.core.DeployContext
import com.lemonz.cloudminer.core.DeployPlan
import com.lemonz.cloudminer.core.DeployRecord
import com.lemonz.cloudminer.core.DeploySeedStore
import com.lemonz.cloudminer.core.DeployService
import com.lemonz.cloudminer.core.InMemorySecretStorage
import com.lemonz.cloudminer.core.KeystoreSecretBox
import com.lemonz.cloudminer.core.StoredDeploySeeds
import com.lemonz.cloudminer.core.DeployStep
import com.lemonz.cloudminer.core.JsonVal
import com.lemonz.cloudminer.core.OnboardingPersisted
import com.lemonz.cloudminer.core.OnboardingStateMachine
import com.lemonz.cloudminer.core.RISK_ACK_VERSION
import com.lemonz.cloudminer.core.RiskAck
import com.lemonz.cloudminer.core.ShieldedAddressValidator
import com.lemonz.cloudminer.core.StepState
import com.lemonz.cloudminer.core.SupabaseApi
import com.lemonz.cloudminer.core.TokenFingerprint
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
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
        var minerStatusBody: String? = null,
    ) {
        val sleeps = ArrayList<Long>()
        var createSubdomainCalls = 0
        var migrationRejected = false
        // Phase 25C (P1-2) — encrypted seed store wired into every harness (own in-memory backing).
        val seedStorage: InMemorySecretStorage = InMemorySecretStorage()
        val seedStore = DeploySeedStore(KeystoreSecretBox(FakeGcmCipher()), seedStorage)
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
            seedStore = seedStore,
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
                        minerStatusBody ?: (
                            "{\"ok\":true,\"regime\":\"cron\",\"hashes_per_invocation\":96,\"cpu_guard_ms\":6," +
                                "\"pins_match\":true,\"pins_configured\":true,\"pins_error\":null," +
                                "\"pins\":{\"chain_id\":\"lec-cloud-1\",\"network_id\":1," +
                                "\"genesis_hash\":\"${CloudTestSupport.GENESIS}\"," +
                                "\"pvk_sha256\":\"${CloudTestSupport.PVK}\",\"circuit_version\":3}}"
                            ),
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
            payoutAddress: String = CloudTestSupport.DEVNET_ZU,
            network: ShieldedAddressValidator.LecNetwork = ShieldedAddressValidator.LecNetwork.DEVNET,
        ): DeployContext = DeployContext(
            role = role,
            archive = archive,
            cfToken = "cf_DEPLOY_TOKEN_123456".toCharArray(),
            sbToken = if (archive == ArchiveChoice.SUPABASE) "sbp_fc_SB_TOKEN_123456".toCharArray() else null,
            accountId = accountId,
            manualAccountId = manualAccountId,
            supabaseProjectRef = if (archive == ArchiveChoice.SUPABASE) CloudTestSupport.PROJECT_REF else null,
            payoutAddress = payoutAddress,
            alarmBoost = alarmBoost,
            network = network,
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

    // ---- Phase 19: live wallet payout address (E-0401 fix) ----------------------------
    private val v2StaticTestnet = "zu21qf2qzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygplyffa6"
    private val v2OneTimeTestnet = "zuot1qf2qyqgzqvzq2ps8pqys5zezyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zqy0pw93a"
    private val v2StaticMainnet = "zu21qfxqzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygpnevpm4"

    @Test
    fun deployContextDefaultsToLiveWalletTestnetNetwork() {
        val ctx = DeployContext(
            role = CloudRole.MINER,
            archive = ArchiveChoice.PURE_CF,
            cfToken = "cf".toCharArray(),
        )
        assertEquals(ShieldedAddressValidator.LecNetwork.TESTNET, ctx.network)
        ctx.close()
    }

    @Test
    fun minerPathAcceptsLiveWalletV2StaticAndOneTimePayoutAddresses() {
        for (addr in listOf(v2StaticTestnet, v2OneTimeTestnet)) {
            val h = Harness()
            val plan = DeployPlan.forRole(CloudRole.MINER, ArchiveChoice.PURE_CF)
            val ctx = h.context(
                CloudRole.MINER,
                payoutAddress = addr,
                network = ShieldedAddressValidator.LecNetwork.TESTNET,
            )
            val rec = runAll(h, plan, ctx)
            assertTrue(rec.completed)
            val uploadBody = CloudTestSupport.bodyText(
                h.callsTo("/workers/scripts/lec-cloud-miner").first { it.method == "PUT" },
            )
            // Only hashes are uploaded — never the raw payout address (v2 prefixes too).
            assertFalse(uploadBody.contains(addr))
            assertFalse(uploadBody.contains(addr.take(24)))
            assertTrue(uploadBody.contains("PAYOUT_ADDR_HASH"))
            assertTrue(uploadBody.contains("MINER_PK"))
        }
    }

    @Test
    fun missingPayoutFailsAtBundleWithActionableE0401ThenRetrySucceeds() {
        val h = Harness()
        val plan = DeployPlan.forRole(CloudRole.MINER, ArchiveChoice.PURE_CF)
        val rec1 = runAll(h, plan, h.context(CloudRole.MINER, payoutAddress = ""))
        assertFalse(rec1.completed)
        assertEquals(DeployStep.BUNDLE, rec1.failedStep)
        val failed = rec1.steps.first { it.step == DeployStep.BUNDLE }.state as StepState.FAILED
        assertEquals("E-0401", failed.code)
        assertTrue(failed.retryable)
        assertTrue(failed.message.contains("zu21")) // tells the user what to paste
        assertTrue(failed.message.contains("payout"))
        assertTrue(h.callsTo("/workers/scripts/").none { it.method == "PUT" })

        // User pastes the wallet address in the wizard field and presses Retry step 3:
        // a fresh context now carries the saved address; steps 1-2 stay DONE.
        val ctx2 = h.context(
            CloudRole.MINER,
            accountId = CloudTestSupport.ACCOUNT_ID,
            payoutAddress = v2StaticTestnet,
            network = ShieldedAddressValidator.LecNetwork.TESTNET,
        )
        val rec2 = runAll(h, plan, ctx2, rec1)
        assertTrue(rec2.completed)
        if (h.callsTo("/user/tokens/verify").size != 1) throw AssertionError("expected a single token verify") 
        assertEquals(
            1,
            h.callsTo("/workers/scripts/lec-cloud-miner").count { it.method == "PUT" && !it.url.endsWith("/schedules") },
        )
    }

    @Test
    fun wrongNetworkV2PayoutFailsRetryableE0804AtBundle() {
        val h = Harness()
        val plan = DeployPlan.forRole(CloudRole.MINER, ArchiveChoice.PURE_CF)
        val rec = runAll(
            h,
            plan,
            h.context(CloudRole.MINER, payoutAddress = v2StaticMainnet, network = ShieldedAddressValidator.LecNetwork.TESTNET),
        )
        assertEquals(DeployStep.BUNDLE, rec.failedStep)
        val failed = rec.steps.first { it.step == DeployStep.BUNDLE }.state as StepState.FAILED
        assertEquals("E-0804", failed.code)
        assertTrue(failed.retryable)
        assertTrue(failed.message.contains("network_id"))
    }

    @Test
    fun bothRolePureCfWithV2PayoutCompletesFullPlan() {
        val h = Harness()
        val plan = DeployPlan.forRole(CloudRole.BOTH, ArchiveChoice.PURE_CF)
        val ctx = h.context(
            CloudRole.BOTH,
            payoutAddress = v2OneTimeTestnet,
            network = ShieldedAddressValidator.LecNetwork.TESTNET,
        )
        val rec = runAll(h, plan, ctx)
        assertTrue(rec.completed)
        assertEquals(6, rec.steps.size)
        assertTrue(rec.steps.all { it.state is StepState.DONE })
        assertEquals(2, h.callsTo("/secrets-bulk").size)
        val pins = h.service.buildPins(ctx)
        assertTrue(pins.nodeUrl!!.endsWith(".workers.dev"))
        assertTrue(pins.minerUrl!!.endsWith(".workers.dev"))
    }

    // ---- Phase 19: end-to-end state-machine + DeployService flow per role ---------------
    private fun machineAtWizard(role: CloudRole): OnboardingStateMachine {
        val m = OnboardingStateMachine(clock = { 5_000L })
        m.dispatch(CloudEvent.Loaded(OnboardingPersisted()))
        m.dispatch(CloudEvent.SelectRole(role))
        m.dispatch(CloudEvent.ToggleAgree)
        m.dispatch(CloudEvent.AcceptRisk(5_000L))
        m.dispatch(
            CloudEvent.TokenVerified(
                TokenFingerprint(
                    provider = CloudProvider.CLOUDFLARE,
                    tokenIdOrPrefix = "tok12345",
                    status = "active",
                    accountId = CloudTestSupport.ACCOUNT_ID,
                    accountName = "dedicated",
                ),
            ),
        )
        if (role != CloudRole.MINER) m.dispatch(CloudEvent.SelectArchive(ArchiveChoice.PURE_CF))
        return m
    }

    /** Mirrors CloudViewModel.runDeploy: run each non-DONE step and feed StepUpdated events. */
    private fun driveDeploy(h: Harness, m: OnboardingStateMachine, ctx: DeployContext): Boolean {
        try {
            val w = m.stage as CloudStage.LiveDeployWizard
            for ((index, step) in w.plan.steps.withIndex()) {
                val cur = m.stage as? CloudStage.LiveDeployWizard ?: return false
                if (cur.steps[index].state is StepState.DONE) continue
                m.dispatch(CloudEvent.StepUpdated(index, StepState.RUNNING))
                val state = h.service.runStep(step, ctx)
                m.dispatch(CloudEvent.StepUpdated(index, state))
                if (state is StepState.FAILED) return false
            }
            val done = m.stage as? CloudStage.LiveDeployWizard ?: return false
            if (done.steps.all { it.state is StepState.DONE }) {
                m.dispatch(CloudEvent.DeployFinished(h.service.buildPins(ctx)))
                return true
            }
            return false
        } finally {
            ctx.close()
        }
    }

    @Test
    fun allRolesPureCfReachLiveMonitorThroughStateMachine() {
        for (role in CloudRole.entries) {
            val h = Harness()
            val m = machineAtWizard(role)
            assertTrue(m.stage is CloudStage.LiveDeployWizard)
            val w = m.stage as CloudStage.LiveDeployWizard
            assertEquals(6, w.steps.size) // PureCF: TOKEN, SUBDOMAIN, BUNDLE, UPLOAD, CONFIGURE, VERIFY
            assertFalse(w.plan.steps.contains(DeployStep.MIGRATE))
            m.dispatch(CloudEvent.StartDeploy)
            val ctx = h.context(
                role,
                accountId = CloudTestSupport.ACCOUNT_ID,
                payoutAddress = v2StaticTestnet,
                network = ShieldedAddressValidator.LecNetwork.TESTNET,
            )
            assertTrue("role $role should finish", driveDeploy(h, m, ctx))
            assertTrue("role $role should be on monitor", m.stage is CloudStage.LiveMonitorDashboard)
            assertTrue(m.persisted.deploy!!.completed)
            val pins = m.persisted.pins!!
            assertEquals(role.hasNode, pins.nodeUrl != null)
            assertEquals(role.hasMiner, pins.minerUrl != null)
            assertEquals(CloudTestSupport.GENESIS, pins.genesisHash)
            assertEquals(CloudTestSupport.PVK, pins.pvkSha256)
            assertEquals(3, pins.circuitVersion)
        }
    }

    @Test
    fun e0401MissingPayoutRetryStep3ThroughStateMachineRecoversAndCompletes() {
        val h = Harness()
        val m = machineAtWizard(CloudRole.MINER)
        m.dispatch(CloudEvent.StartDeploy)
        val ctx1 = h.context(
            CloudRole.MINER,
            accountId = CloudTestSupport.ACCOUNT_ID,
            payoutAddress = "",
            network = ShieldedAddressValidator.LecNetwork.TESTNET,
        )
        assertFalse(driveDeploy(h, m, ctx1))
        val failedWizard = m.stage as CloudStage.LiveDeployWizard
        assertFalse(failedWizard.running)
        val bundleIdx = failedWizard.steps.indexOfFirst { it.step == DeployStep.BUNDLE }
        val failed = failedWizard.steps[bundleIdx].state as StepState.FAILED
        assertEquals("E-0401", failed.code)
        assertTrue(failed.retryable)
        assertEquals(DeployStep.BUNDLE, m.persisted.deploy!!.failedStep)

        // User types/pastes the live wallet address (saved by CloudViewModel) and taps
        // "Retry step 3": a fresh context carries the saved payout address.
        m.dispatch(CloudEvent.RetryStep(bundleIdx))
        assertTrue((m.stage as CloudStage.LiveDeployWizard).running)
        val ctx2 = h.context(
            CloudRole.MINER,
            accountId = CloudTestSupport.ACCOUNT_ID,
            payoutAddress = v2StaticTestnet,
            network = ShieldedAddressValidator.LecNetwork.TESTNET,
        )
        assertTrue(driveDeploy(h, m, ctx2))
        assertTrue(m.stage is CloudStage.LiveMonitorDashboard)
        assertTrue(m.persisted.deploy!!.completed)
        assertEquals(1, h.callsTo("/user/tokens/verify").size)
        assertEquals(1, h.callsTo("/workers/scripts/lec-cloud-miner").count { it.method == "PUT" && !it.url.endsWith("/schedules") })
    }

    @Test
    fun uploadFailureThenRetryThroughStateMachineCompletes() {
        val h = Harness(uploadStatus = 400)
        val m = machineAtWizard(CloudRole.BOTH)
        m.dispatch(CloudEvent.StartDeploy)
        val ctx1 = h.context(
            CloudRole.BOTH,
            accountId = CloudTestSupport.ACCOUNT_ID,
            payoutAddress = v2StaticTestnet,
            network = ShieldedAddressValidator.LecNetwork.TESTNET,
        )
        assertFalse(driveDeploy(h, m, ctx1))
        val w = m.stage as CloudStage.LiveDeployWizard
        val uploadIdx = w.steps.indexOfFirst { it.step == DeployStep.UPLOAD }
        assertTrue(w.steps[uploadIdx].state is StepState.FAILED)
        assertEquals(DeployStep.UPLOAD, m.persisted.deploy!!.failedStep)
        h.uploadStatus = 200
        m.dispatch(CloudEvent.RetryStep(uploadIdx))
        val ctx2 = h.context(
            CloudRole.BOTH,
            accountId = CloudTestSupport.ACCOUNT_ID,
            payoutAddress = v2StaticTestnet,
            network = ShieldedAddressValidator.LecNetwork.TESTNET,
        )
        assertTrue(driveDeploy(h, m, ctx2))
        assertTrue(m.stage is CloudStage.LiveMonitorDashboard)
    }

    // ---- Phase 20: miner pin env alignment (EXPECTED_GENESIS_HASH) + precise E-0703 ----

    @Test
    fun minerUploadCarriesExpectedGenesisPinAndHashOnlyPayoutBindings() {
        val h = Harness()
        val plan = DeployPlan.forRole(CloudRole.MINER, ArchiveChoice.PURE_CF)
        val ctx = h.context(
            CloudRole.MINER,
            payoutAddress = v2StaticTestnet,
            network = ShieldedAddressValidator.LecNetwork.TESTNET,
        )
        val rec = runAll(h, plan, ctx)
        assertTrue(rec.completed)
        val uploadBody = CloudTestSupport.bodyText(
            h.callsTo("/workers/scripts/lec-cloud-miner").first { it.method == "PUT" },
        )
        // cloud-miner.ts pinsFromEnv() reads EXPECTED_GENESIS_HASH (never a bare GENESIS_HASH).
        assertTrue(uploadBody.contains("\"name\":\"EXPECTED_GENESIS_HASH\""))
        assertTrue(uploadBody.contains(CloudTestSupport.GENESIS))
        assertFalse(uploadBody.contains("\"name\":\"GENESIS_HASH\""))
        assertTrue(uploadBody.contains("\"name\":\"EXPECTED_PVK_SHA256\""))
        assertTrue(uploadBody.contains("\"name\":\"CIRCUIT_VERSION\""))
        assertTrue(uploadBody.contains("\"name\":\"CHAIN_ID\""))
        assertTrue(uploadBody.contains("\"name\":\"NETWORK_ID\""))
        assertTrue(uploadBody.contains("\"name\":\"PAYOUT_ADDR_HASH\""))
        assertTrue(uploadBody.contains("\"name\":\"MINER_PK\""))
        // The raw address is still never uploaded (S-09).
        assertFalse(uploadBody.contains(v2StaticTestnet))
        // Make sure the placeholder replaced with real 64-hex digests (not left as ${...}).
        assertFalse(uploadBody.contains("\${PAYOUT_ADDR_HASH}"))
        assertFalse(uploadBody.contains("\${MINER_PK}"))
    }

    @Test
    fun nodeUploadCarriesTestnetFaucetFlagAndSecretsProvisionValidatorsAndRateSecret() {
        val h = Harness()
        val plan = DeployPlan.forRole(CloudRole.NODE, ArchiveChoice.PURE_CF)
        val ctx = h.context(CloudRole.NODE)
        val rec = runAll(h, plan, ctx)
        assertTrue(rec.completed)
        val uploadBody = CloudTestSupport.bodyText(
            h.callsTo("/workers/scripts/lec-node").first { it.method == "PUT" },
        )
        assertTrue(uploadBody.contains("\"name\":\"TESTNET_FAUCET_ENABLED\""))
        assertTrue(uploadBody.contains("\"text\":\"1\""))
        // Phase 22A/23C — every one-tap node (fresh or after Rerun deploy) joins lec-edge
        // peer sync and pins the faucet operator PUBLIC key (never a secret).
        assertTrue(uploadBody.contains("\"name\":\"BOOTSTRAP_PEERS\""))
        assertTrue(uploadBody.contains(DeployService.DEFAULT_BOOTSTRAP_PEERS))
        assertTrue(uploadBody.contains("\"name\":\"PEERS_REGISTRY_URL\""))
        assertTrue(uploadBody.contains(DeployService.DEFAULT_PEERS_REGISTRY_URL))
        assertTrue(uploadBody.contains("\"name\":\"FAUCET_OPERATOR_PUBKEY\""))
        assertTrue(uploadBody.contains(DeployService.DEFAULT_FAUCET_OPERATOR_PUBKEY))
        val secretsJson = CloudTestSupport.parseJsonBody(h.callsTo("/secrets-bulk").single()) as JsonVal.Obj
        val secretMap = secretsJson.fields["secrets"] as JsonVal.Obj
        for (name in listOf("BOOTSTRAP_VALIDATOR_MASTER_SEED", "FAUCET_RATE_SECRET")) {
            val entry = secretMap.fields[name] as? JsonVal.Obj
            assertNotNull("node secret $name must be provisioned", entry)
            assertEquals("secret_text", ((entry!!.fields["type"] as JsonVal.Str).value))
            assertEquals(64, ((entry.fields["text"] as JsonVal.Str).value).length)
        }
        // Distinct secrets (domain separation: rate secret != any signing seed) and zeroized.
        val rate = (secretMap.fields["FAUCET_RATE_SECRET"] as JsonVal.Obj).fields["text"] as JsonVal.Str
        val master = (secretMap.fields["BOOTSTRAP_VALIDATOR_MASTER_SEED"] as JsonVal.Obj).fields["text"] as JsonVal.Str
        val signing = (secretMap.fields["NODE_SIGNING_KEY"] as JsonVal.Obj).fields["text"] as JsonVal.Str
        assertTrue(rate.value != master.value && rate.value != signing.value && master.value != signing.value)
        assertTrue(ctx.validatorMasterSeed!!.all { it == 0.toByte() })
        assertTrue(ctx.faucetRateSecret!!.all { it == 0.toByte() })
    }

    @Test
    fun minerMissingPinsAtVerifyFailsE0703NamingTheExactMissingBinding() {
        val h = Harness(
            minerStatusBody = "{\"ok\":true,\"regime\":\"cron\",\"pins\":null,\"pins_configured\":false," +
                "\"pins_error\":\"EXPECTED_GENESIS_HASH (64-hex) is required\"}",
        )
        val plan = DeployPlan.forRole(CloudRole.MINER, ArchiveChoice.PURE_CF)
        val rec = runAll(h, plan, h.context(CloudRole.MINER))
        assertFalse(rec.completed)
        assertEquals(DeployStep.VERIFY, rec.failedStep)
        val failed = rec.steps.last().state as StepState.FAILED
        assertEquals(CloudErrorCodes.E_0703, failed.code)
        assertFalse(failed.retryable)
        assertTrue(failed.message.contains("EXPECTED_GENESIS_HASH"))
        assertTrue(failed.message.contains("pins_configured=false"))
        assertTrue(failed.message.contains("fail-closed"))
    }

    @Test
    fun minerPinMismatchAtVerifyNamesFieldAndBothValues() {
        val h = Harness(
            minerStatusBody = "{\"ok\":true,\"regime\":\"cron\",\"pins_configured\":true,\"pins_match\":true," +
                "\"pins\":{\"chain_id\":\"lec-cloud-1\",\"network_id\":1,\"genesis_hash\":\"${"ab".repeat(32)}\"," +
                "\"pvk_sha256\":\"${CloudTestSupport.PVK}\",\"circuit_version\":3}}",
        )
        val plan = DeployPlan.forRole(CloudRole.MINER, ArchiveChoice.PURE_CF)
        val rec = runAll(h, plan, h.context(CloudRole.MINER))
        assertEquals(DeployStep.VERIFY, rec.failedStep)
        val failed = rec.steps.last().state as StepState.FAILED
        assertEquals(CloudErrorCodes.E_0703, failed.code)
        assertTrue(failed.message.contains("genesis_hash"))
        assertTrue(failed.message.contains("abababababababab"))
        assertTrue(failed.message.contains("1111111111111111"))

        // Same for a pvk / circuit-version mismatch (each field named explicitly).
        val h2 = Harness(
            minerStatusBody = "{\"ok\":true,\"pins_configured\":true,\"pins_match\":true," +
                "\"pins\":{\"genesis_hash\":\"${CloudTestSupport.GENESIS}\"," +
                "\"pvk_sha256\":\"${"cd".repeat(32)}\",\"circuit_version\":2}}",
        )
        val rec2 = runAll(h2, plan, h2.context(CloudRole.MINER))
        val failed2 = rec2.steps.last().state as StepState.FAILED
        assertEquals(CloudErrorCodes.E_0703, failed2.code)
        assertTrue(failed2.message.contains("pvk_sha256"))
        assertTrue(failed2.message.contains("circuit_version miner=2 bundle=3"))
    }

    // ---- Phase 25C (P1-2): Rerun deploy must reuse the persisted seeds, never rotate ----

    private fun secretsText(h: Harness, script: String): Map<String, String> {
        val call = h.callsTo("/secrets-bulk").last { it.url.contains("/$script/") }
        val json = CloudTestSupport.parseJsonBody(call) as JsonVal.Obj
        val secrets = json.fields["secrets"] as JsonVal.Obj
        return secrets.fields.mapValues { (_, v) -> ((v as JsonVal.Obj).fields["text"] as JsonVal.Str).value }
    }

    private fun minerIdFromUpload(h: Harness): String? {
        val upload = h.callsTo("/workers/scripts/lec-cloud-miner")
            .last { it.method == "PUT" && !it.url.endsWith("/schedules") && !it.url.contains("/subdomain") }
        return Regex("\"name\":\"MINER_ID\",\"text\":\"([0-9a-f]{16})\"")
            .find(CloudTestSupport.bodyText(upload))?.groupValues?.get(1)
    }

    @Test
    fun firstDeployGeneratesAndPersistsSeedsEncrypted() {
        val h = Harness()
        val plan = DeployPlan.forRole(CloudRole.BOTH, ArchiveChoice.PURE_CF)
        val ctx = h.context(CloudRole.BOTH)
        assertTrue(runAll(h, plan, ctx).completed)
        val nodeSecrets = secretsText(h, "lec-node")
        val minerSecrets = secretsText(h, "lec-cloud-miner")
        val nodeKey = nodeSecrets["NODE_KEY"]!!
        assertTrue(Regex("^[0-9a-f]{64}$").matches(nodeKey))
        assertEquals(nodeKey, nodeSecrets["NODE_SIGNING_KEY"]) // same Ed25519 seed, as before
        assertNotNull(nodeSecrets["BOOTSTRAP_VALIDATOR_MASTER_SEED"])
        assertNotNull(nodeSecrets["FAUCET_RATE_SECRET"])
        val minerSeed = minerSecrets["MINER_SECRET_SEED"]!!
        val minerId = minerIdFromUpload(h)!!

        // Persisted: the store holds exactly the uploaded seeds + MINER_ID for this account.
        val stored = h.seedStore.load(CloudTestSupport.ACCOUNT_ID)
        assertNotNull(stored)
        assertEquals(nodeKey, stored!!.nodeKeyHex)
        assertEquals(nodeSecrets["BOOTSTRAP_VALIDATOR_MASTER_SEED"], stored.validatorMasterSeedHex)
        assertEquals(nodeSecrets["FAUCET_RATE_SECRET"], stored.faucetRateSecretHex)
        assertEquals(minerSeed, stored.minerSecretSeedHex)
        assertEquals(minerId, stored.minerId)

        // Only one sealed blob was written (save skipped when nothing changed).
        assertEquals(1, h.seedStorage.writeCount)
        // Encrypted at rest: the stored bytes never contain the plaintext secret hex.
        val blob = h.seedStorage.read(DeploySeedStore.FILE_NAME)!!
        assertFalse(String(blob, Charsets.ISO_8859_1).contains(nodeKey))
        assertFalse(String(blob, Charsets.ISO_8859_1).contains(minerSeed))
        assertFalse(String(blob, Charsets.ISO_8859_1).contains(minerId))
        // Memory copies in the context are zeroized after the run.
        assertTrue(ctx.nodeSecretSeed!!.all { it == 0.toByte() })
        assertTrue(ctx.minerSecretSeed!!.all { it == 0.toByte() })
    }

    @Test
    fun rerunDeployReusesTheExactSameStoredSeedsAndMinerId() {
        val h = Harness()
        val plan = DeployPlan.forRole(CloudRole.BOTH, ArchiveChoice.PURE_CF)
        assertTrue(runAll(h, plan, h.context(CloudRole.BOTH)).completed)
        val firstNode = secretsText(h, "lec-node")
        val firstMiner = secretsText(h, "lec-cloud-miner")
        val firstMinerId = minerIdFromUpload(h)!!
        assertEquals(1, h.seedStorage.writeCount)

        // "Rerun deploy": a brand-new DeployRecord + brand-new DeployContext (fresh random
        // sequence, as CloudViewModel.buildContext does). No context field is carried over.
        val rec2 = runAll(h, plan, h.context(CloudRole.BOTH))
        assertTrue(rec2.completed)
        val secondNode = secretsText(h, "lec-node")
        val secondMiner = secretsText(h, "lec-cloud-miner")
        val secondMinerId = minerIdFromUpload(h)!!

        // Same keys: NODE_KEY / NODE_SIGNING_KEY / validator master / faucet rate / miner seed / MINER_ID.
        assertEquals(firstNode["NODE_KEY"], secondNode["NODE_KEY"])
        assertEquals(firstNode["NODE_SIGNING_KEY"], secondNode["NODE_SIGNING_KEY"])
        assertEquals(firstNode["BOOTSTRAP_VALIDATOR_MASTER_SEED"], secondNode["BOOTSTRAP_VALIDATOR_MASTER_SEED"])
        assertEquals(firstNode["FAUCET_RATE_SECRET"], secondNode["FAUCET_RATE_SECRET"])
        assertEquals(firstMiner["MINER_SECRET_SEED"], secondMiner["MINER_SECRET_SEED"])
        assertEquals(firstMinerId, secondMinerId)
        // Nothing new was generated → no extra sealed write.
        assertEquals(1, h.seedStorage.writeCount)
    }

    @Test
    fun rerunAfterNodeOnlyStoredSeedsKeepsNodeKeysAndAddsMinerOnBothRole() {
        // A miner-only → nothing; node-only → keeps node keys → a later BOTH run keeps them.
        val h = Harness()
        val nodePlan = DeployPlan.forRole(CloudRole.NODE, ArchiveChoice.PURE_CF)
        assertTrue(runAll(h, nodePlan, h.context(CloudRole.NODE)).completed)
        val firstNode = secretsText(h, "lec-node")

        val bothPlan = DeployPlan.forRole(CloudRole.BOTH, ArchiveChoice.PURE_CF)
        assertTrue(runAll(h, bothPlan, h.context(CloudRole.BOTH)).completed)
        val secondNode = secretsText(h, "lec-node")
        assertEquals(firstNode["NODE_KEY"], secondNode["NODE_KEY"])
        assertEquals(firstNode["BOOTSTRAP_VALIDATOR_MASTER_SEED"], secondNode["BOOTSTRAP_VALIDATOR_MASTER_SEED"])
        assertEquals(firstNode["FAUCET_RATE_SECRET"], secondNode["FAUCET_RATE_SECRET"])
        // The miner material that did not exist before was generated once and stored (2 writes).
        assertEquals(2, h.seedStorage.writeCount)
        val stored = h.seedStore.load(CloudTestSupport.ACCOUNT_ID)!!
        assertEquals(firstNode["NODE_KEY"], stored.nodeKeyHex)
        assertNotNull(stored.minerSecretSeedHex)
        assertNotNull(stored.minerId)
    }

    @Test
    fun withoutSeedStoreEveryRunGeneratesFreshSeedsAsBefore() {
        // Null seedStore keeps the legacy per-run behaviour (no persistence wired).
        val h = Harness()
        val legacy = DeployService(
            cf = h.cf,
            sb = h.sb,
            bundle = h.fixture.bundle,
            probeTransport = h.transport,
            random = SecureRandom().apply { setSeed(7L) },
            clock = { 5_000L },
            sleep = { h.sleeps.add(it) },
            verifyPollAttempts = 2,
            verifyPollIntervalMs = 0L,
            seedStore = null,
        )
        val plan = DeployPlan.forRole(CloudRole.NODE, ArchiveChoice.PURE_CF)
        val ctx = h.context(CloudRole.NODE)
        assertTrue(legacy.runAll(plan, ctx, DeployRecord.empty(plan, 5_000L)).completed)
        assertNull(h.seedStore.load(CloudTestSupport.ACCOUNT_ID))
    }
}
