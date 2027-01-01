package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.ArchiveChoice
import com.lemonz.cloudminer.core.CloudErrorCodes
import com.lemonz.cloudminer.core.CloudEvent
import com.lemonz.cloudminer.core.CloudProvider
import com.lemonz.cloudminer.core.CloudRole
import com.lemonz.cloudminer.core.CloudStage
import com.lemonz.cloudminer.core.DeployRecord
import com.lemonz.cloudminer.core.DeployStep
import com.lemonz.cloudminer.core.DeployedPins
import com.lemonz.cloudminer.core.DeployPlan
import com.lemonz.cloudminer.core.DeployService
import com.lemonz.cloudminer.core.LEGACY_POOL_ACK_VERSION
import com.lemonz.cloudminer.core.OnboardingPersisted
import com.lemonz.cloudminer.core.OnboardingStateMachine
import com.lemonz.cloudminer.core.RISK_ACK_VERSION
import com.lemonz.cloudminer.core.RiskAck
import com.lemonz.cloudminer.core.RiskText
import com.lemonz.cloudminer.core.StepRecord
import com.lemonz.cloudminer.core.StepState
import com.lemonz.cloudminer.core.TokenFingerprint
import com.lemonz.cloudminer.core.TokenMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class OnboardingStateMachineTest {
    private val now = 1_800_000_000_000L

    private fun cfFp(status: String = "active", accountId: String? = CloudTestSupport.ACCOUNT_ID) = TokenFingerprint(
        provider = CloudProvider.CLOUDFLARE,
        tokenIdOrPrefix = "tok12345",
        status = status,
        accountId = accountId,
        accountName = "dedicated-account",
    )

    private fun sbFp(
        status: String = "ACTIVE_HEALTHY",
        ref: String? = CloudTestSupport.PROJECT_REF,
        legacy: Boolean = false,
    ) = TokenFingerprint(
        provider = CloudProvider.SUPABASE,
        tokenIdOrPrefix = if (legacy) "sbp_…" else "sbp_fc…",
        status = status,
        projectRef = ref,
        projectStatus = status,
        legacyFullAccess = legacy,
    )

    private fun pins() = DeployedPins(
        genesisHash = CloudTestSupport.GENESIS,
        pvkSha256 = CloudTestSupport.PVK,
        circuitVersion = 3,
        nodeId = "abcdef0123456789",
        nodeUrl = "https://lec-node.lec-abcd.workers.dev",
        minerUrl = "https://lec-cloud-miner.lec-abcd.workers.dev",
        bundleSha256 = "b".repeat(64),
        recordedAtMs = now,
    )

    private fun machineAtRoleSelect(): OnboardingStateMachine {
        val m = OnboardingStateMachine()
        m.dispatch(CloudEvent.Loaded(OnboardingPersisted()))
        return m
    }

    private fun machineAtTokenEntry(role: CloudRole = CloudRole.NODE): OnboardingStateMachine {
        val m = machineAtRoleSelect()
        m.dispatch(CloudEvent.SelectRole(role))
        m.dispatch(CloudEvent.ToggleAgree)
        m.dispatch(CloudEvent.AcceptRisk(now))
        return m
    }

    private fun machineAtWizard(role: CloudRole = CloudRole.MINER, archive: ArchiveChoice = ArchiveChoice.PURE_CF): OnboardingStateMachine {
        val m = machineAtTokenEntry(role)
        m.dispatch(CloudEvent.TokenVerified(cfFp()))
        if (role != CloudRole.MINER) {
            m.dispatch(CloudEvent.SelectArchive(archive))
            if (archive == ArchiveChoice.SUPABASE) m.dispatch(CloudEvent.TokenVerified(sbFp()))
        }
        return m
    }

    private fun completeSteps(m: OnboardingStateMachine, detailOverride: Map<DeployStep, String> = emptyMap()) {
        val w = m.stage as CloudStage.LiveDeployWizard
        m.dispatch(CloudEvent.StartDeploy)
        for ((idx, rec) in w.steps.withIndex()) {
            val detail = detailOverride[rec.step] ?: if (rec.step == DeployStep.MIGRATE) DeployService.CONTRACT_OK_DETAIL else "ok"
            m.dispatch(CloudEvent.StepUpdated(idx, StepState.DONE(detail)))
        }
    }

    @Test
    fun riskTextContainsMandatoryFaEnAndTos() {
        assertTrue(RiskText.TITLE_FA.contains("از اکانت اصلی خود استفاده نکنید"))
        assertEquals("⚠️ Do NOT use your primary account.", RiskText.TITLE_EN)
        assertTrue(RiskText.TOS_NOTICE_FA.contains("شرایط استفادهٔ (ToS)"))
        assertTrue(RiskText.TOS_NOTICE_EN.contains("Terms of Service"))
        assertEquals("p7.1", RISK_ACK_VERSION)
        assertTrue(RiskText.BODY_FA.any { it.contains("ToS") })
    }

    @Test
    fun loadedWithoutRiskAckLandsOnRoleSelectAndBlocksTokenEntry() {
        val m = OnboardingStateMachine()
        m.dispatch(CloudEvent.Loaded(OnboardingPersisted(role = CloudRole.NODE)))
        assertTrue(m.stage is CloudStage.RoleSelect)
        assertFalse(m.canEnterTokenEntry())
        m.dispatch(CloudEvent.OpenToken(CloudProvider.CLOUDFLARE))
        assertTrue(m.stage is CloudStage.RoleSelect)
        assertEquals("risk_ack_required", m.lastRejected)
    }

    @Test
    fun selectRoleGoesToRiskWarningUntilRiskAcceptedForCurrentVersion() {
        val m = machineAtRoleSelect()
        m.dispatch(CloudEvent.SelectRole(CloudRole.MINER))
        val stage = m.stage as CloudStage.RiskWarning
        assertFalse(stage.agreed)
        assertEquals(CloudRole.MINER, m.persisted.role)
        // stale risk ack version does not count
        m.dispatch(CloudEvent.Loaded(OnboardingPersisted(role = CloudRole.MINER, riskAck = RiskAck("p7.0", now))))
        m.dispatch(CloudEvent.OpenToken(CloudProvider.CLOUDFLARE))
        assertTrue(m.stage is CloudStage.RoleSelect)
        assertEquals("risk_ack_required", m.lastRejected)
    }

    @Test
    fun acceptRiskRequiresExplicitAgreeCheckbox() {
        val m = machineAtRoleSelect()
        m.dispatch(CloudEvent.SelectRole(CloudRole.NODE))
        m.dispatch(CloudEvent.AcceptRisk(now))
        assertTrue(m.stage is CloudStage.RiskWarning)
        assertEquals("agree_required", m.lastRejected)
        assertNull(m.persisted.riskAck)
        m.dispatch(CloudEvent.ToggleAgree)
        m.dispatch(CloudEvent.AcceptRisk(now))
        val te = m.stage as CloudStage.TokenEntry
        assertEquals(CloudProvider.CLOUDFLARE, te.provider)
        assertEquals(TokenMode.SCOPED_RECOMMENDED, te.mode)
        assertEquals(RiskAck(RISK_ACK_VERSION, now), m.persisted.riskAck)
        assertTrue(m.canEnterTokenEntry())
    }

    @Test
    fun declineRiskReturnsToRoleSelectAndClearsRole() {
        val m = machineAtRoleSelect()
        m.dispatch(CloudEvent.SelectRole(CloudRole.BOTH))
        m.dispatch(CloudEvent.DeclineRisk)
        assertTrue(m.stage is CloudStage.RoleSelect)
        assertNull(m.persisted.role)
        assertNull(m.persisted.riskAck)
    }

    @Test
    fun fullAccessModeRequiresDoubleConfirmBeforeSubmit() {
        val m = machineAtTokenEntry()
        assertTrue(m.submitEnabled())
        m.dispatch(CloudEvent.SetTokenMode(TokenMode.FULL_ACCESS_ACK))
        var te = m.stage as CloudStage.TokenEntry
        assertEquals(TokenMode.FULL_ACCESS_ACK, te.mode)
        assertFalse(te.fullAccessAck)
        assertFalse(m.submitEnabled())
        m.dispatch(CloudEvent.SubmitToken)
        assertEquals("full_access_ack_required", m.lastRejected)
        m.dispatch(CloudEvent.SetFullAccessAck(true))
        assertTrue(m.submitEnabled())
        // switching mode clears the acknowledgement
        m.dispatch(CloudEvent.SetTokenMode(TokenMode.SCOPED_RECOMMENDED))
        m.dispatch(CloudEvent.SetTokenMode(TokenMode.FULL_ACCESS_ACK))
        te = m.stage as CloudStage.TokenEntry
        assertFalse(te.fullAccessAck)
    }

    @Test
    fun submitTokenMarksVerifyingAndTokenFailedSurfacesE0701() {
        val m = machineAtTokenEntry()
        m.dispatch(CloudEvent.SubmitToken)
        assertTrue((m.stage as CloudStage.TokenEntry).verifying)
        m.dispatch(CloudEvent.TokenFailed(CloudErrorCodes.E_0701, "token status is expired"))
        val te = m.stage as CloudStage.TokenEntry
        assertFalse(te.verifying)
        assertEquals(CloudErrorCodes.E_0701, te.errorCode)
    }

    @Test
    fun inactiveCloudflareTokenIsRejectedAndStaysOnTokenEntry() {
        val m = machineAtTokenEntry()
        m.dispatch(CloudEvent.TokenVerified(cfFp(status = "expired")))
        val te = m.stage as CloudStage.TokenEntry
        assertEquals(CloudErrorCodes.E_0701, te.errorCode)
    }

    @Test
    fun missingAccountIdIsRejected() {
        val m = machineAtTokenEntry()
        m.dispatch(CloudEvent.TokenVerified(cfFp(accountId = null)))
        val te = m.stage as CloudStage.TokenEntry
        assertEquals(CloudErrorCodes.E_0701, te.errorCode)
    }

    @Test
    fun minerSkipsArchiveChoiceAndStartsDeployWizard() {
        val m = machineAtTokenEntry(CloudRole.MINER)
        m.dispatch(CloudEvent.TokenVerified(cfFp()))
        val w = m.stage as CloudStage.LiveDeployWizard
        assertEquals(CloudRole.MINER, w.plan.role)
        assertEquals(ArchiveChoice.PURE_CF, w.plan.archive)
        assertFalse(w.plan.steps.contains(DeployStep.MIGRATE))
        assertEquals(6, w.steps.size)
        assertNotNull(m.persisted.deploy)
    }

    @Test
    fun nodeGoesToArchiveChoiceAndSupabaseAsksForSupabaseToken() {
        val m = machineAtTokenEntry(CloudRole.NODE)
        m.dispatch(CloudEvent.TokenVerified(cfFp()))
        val archive = m.stage as CloudStage.ArchiveStage
        assertEquals(ArchiveChoice.PURE_CF, archive.choice)
        assertEquals(CloudTestSupport.ACCOUNT_ID, m.persisted.accountId)
        m.dispatch(CloudEvent.SelectArchive(ArchiveChoice.SUPABASE))
        val te = m.stage as CloudStage.TokenEntry
        assertEquals(CloudProvider.SUPABASE, te.provider)
        assertEquals(TokenMode.SCOPED_RECOMMENDED, te.mode)
    }

    @Test
    fun supabaseLegacyTokenNeedsFullAccessAck() {
        val m = machineAtTokenEntry(CloudRole.NODE)
        m.dispatch(CloudEvent.TokenVerified(cfFp()))
        m.dispatch(CloudEvent.SelectArchive(ArchiveChoice.SUPABASE))
        m.dispatch(CloudEvent.TokenVerified(sbFp(legacy = true)))
        val te = m.stage as CloudStage.TokenEntry
        assertEquals(CloudErrorCodes.E_0701, te.errorCode)
        assertTrue(te.errorMessage?.contains("Legacy") == true)
    }

    @Test
    fun supabaseProjectMustBeActiveHealthy() {
        val m = machineAtTokenEntry(CloudRole.NODE)
        m.dispatch(CloudEvent.TokenVerified(cfFp()))
        m.dispatch(CloudEvent.SelectArchive(ArchiveChoice.SUPABASE))
        m.dispatch(CloudEvent.TokenVerified(sbFp(status = "INACTIVE")))
        val te = m.stage as CloudStage.TokenEntry
        assertEquals(CloudErrorCodes.E_0701, te.errorCode)
    }

    @Test
    fun supabaseArchivePlanIncludesMigrateAndReachesMonitorOnlyWithContractOk() {
        val m = machineAtTokenEntry(CloudRole.NODE)
        m.dispatch(CloudEvent.TokenVerified(cfFp()))
        m.dispatch(CloudEvent.SelectArchive(ArchiveChoice.SUPABASE))
        m.dispatch(CloudEvent.TokenVerified(sbFp()))
        val w = m.stage as CloudStage.LiveDeployWizard
        assertTrue(w.plan.steps.contains(DeployStep.MIGRATE))
        assertEquals(7, w.steps.size)
        completeSteps(m, detailOverride = mapOf(DeployStep.MIGRATE to "something_else"))
        m.dispatch(CloudEvent.DeployFinished(pins()))
        // INV-7: refused; MIGRATE marked E-0702
        val w2 = m.stage as CloudStage.LiveDeployWizard
        val migrate = w2.steps.first { it.step == DeployStep.MIGRATE }.state as StepState.FAILED
        assertEquals(CloudErrorCodes.E_0702, migrate.code)
        assertEquals("contract_check_required", m.lastRejected)
        // retry MIGRATE, finish correctly, then finish deploy
        m.dispatch(CloudEvent.RetryStep(w2.steps.indexOfFirst { it.step == DeployStep.MIGRATE }))
        m.dispatch(CloudEvent.StepUpdated(w2.steps.indexOfFirst { it.step == DeployStep.MIGRATE }, StepState.DONE(DeployService.CONTRACT_OK_DETAIL)))
        m.dispatch(CloudEvent.DeployFinished(pins()))
        assertTrue(m.stage is CloudStage.LiveMonitorDashboard)
        assertTrue(m.persisted.deploy!!.completed)
        assertNotNull(m.persisted.pins)
    }

    @Test
    fun stepUpdatesAndRetryRules() {
        val m = machineAtWizard(CloudRole.MINER)
        m.dispatch(CloudEvent.StartDeploy)
        var w = m.stage as CloudStage.LiveDeployWizard
        assertTrue(w.running)
        m.dispatch(CloudEvent.StepUpdated(0, StepState.DONE("ok")))
        m.dispatch(CloudEvent.StepUpdated(1, StepState.FAILED(CloudErrorCodes.E_0706, retryable = true, message = "timeout")))
        w = m.stage as CloudStage.LiveDeployWizard
        assertFalse(w.running)
        assertEquals(DeployStep.SUBDOMAIN, m.persisted.deploy!!.failedStep)
        // DONE step is immutable
        m.dispatch(CloudEvent.StepUpdated(0, StepState.PENDING))
        assertEquals("done_step_is_immutable", m.lastRejected)
        // Retry only works on retryable FAILED step
        m.dispatch(CloudEvent.RetryStep(0))
        assertEquals("step_not_failed", m.lastRejected)
        m.dispatch(CloudEvent.RetryStep(1))
        w = m.stage as CloudStage.LiveDeployWizard
        assertEquals(StepState.RUNNING, w.steps[1].state)
        assertTrue(w.running)
    }

    @Test
    fun nonRetryableFailureCannotBeRetried() {
        val m = machineAtWizard(CloudRole.MINER)
        m.dispatch(CloudEvent.StartDeploy)
        m.dispatch(CloudEvent.StepUpdated(0, StepState.FAILED(CloudErrorCodes.E_0705, retryable = false)))
        m.dispatch(CloudEvent.RetryStep(0))
        assertEquals("step_not_retryable", m.lastRejected)
    }

    @Test
    fun deployFinishedRequiresAllStepsDone() {
        val m = machineAtWizard(CloudRole.MINER)
        m.dispatch(CloudEvent.StartDeploy)
        m.dispatch(CloudEvent.StepUpdated(0, StepState.DONE("ok")))
        m.dispatch(CloudEvent.DeployFinished(pins()))
        assertEquals("steps_incomplete", m.lastRejected)
        assertTrue(m.stage is CloudStage.LiveDeployWizard)
    }

    @Test
    fun resumeFromPersistedIncompleteDeploySkipsDoneSteps() {
        val plan = DeployPlan.forRole(CloudRole.NODE, ArchiveChoice.PURE_CF)
        val steps = plan.steps.mapIndexed { i, s ->
            StepRecord(s, if (i < 3) StepState.DONE("ok") else StepState.PENDING)
        }
        val rec = DeployRecord(plan.id, plan.role, plan.archive, steps, completed = false)
        val persisted = OnboardingPersisted(
            role = CloudRole.NODE,
            riskAck = RiskAck(RISK_ACK_VERSION, now),
            deploy = rec,
        )
        val m = OnboardingStateMachine()
        m.dispatch(CloudEvent.Loaded(persisted))
        val w = m.stage as CloudStage.LiveDeployWizard
        assertTrue(w.resumable)
        assertEquals(3, w.steps.count { it.state is StepState.DONE })
        m.dispatch(CloudEvent.StartDeploy)
        assertTrue((m.stage as CloudStage.LiveDeployWizard).running)
    }

    @Test
    fun completedPersistedDeployOpensMonitor() {
        val plan = DeployPlan.forRole(CloudRole.MINER, ArchiveChoice.PURE_CF)
        val rec = DeployRecord(plan.id, plan.role, plan.archive, plan.steps.map { StepRecord(it, StepState.DONE("ok")) }, completed = true)
        val persisted = OnboardingPersisted(
            role = CloudRole.MINER,
            riskAck = RiskAck(RISK_ACK_VERSION, now),
            deploy = rec,
            pins = pins(),
        )
        val m = OnboardingStateMachine()
        m.dispatch(CloudEvent.Loaded(persisted))
        assertTrue(m.stage is CloudStage.LiveMonitorDashboard)
    }

    @Test
    fun wipeDeployTokenKeepsMonitorTokenFreeAndBlocksTokenActions() {
        val m = machineAtWizard(CloudRole.BOTH)
        completeSteps(m)
        m.dispatch(CloudEvent.DeployFinished(pins()))
        assertTrue(m.stage is CloudStage.LiveMonitorDashboard)
        m.dispatch(CloudEvent.WipeDeployToken(now))
        assertFalse(m.persisted.deployTokenPresent)
        val snap = (m.stage as CloudStage.LiveMonitorDashboard).snapshot
        assertFalse(snap.deployTokenPresent)
        m.dispatch(CloudEvent.ToggleMinerPause(now))
        assertEquals("token_required", m.lastRejected)
        m.dispatch(CloudEvent.RotateToken(cfFp()))
        assertTrue(m.persisted.deployTokenPresent)
    }

    @Test
    fun toggleMinerPauseAndSwitchNodeUpdateStateAndBanner() {
        val m = machineAtWizard(CloudRole.MINER)
        completeSteps(m)
        m.dispatch(CloudEvent.DeployFinished(pins()))
        m.dispatch(CloudEvent.ToggleMinerPause(now))
        assertTrue(m.persisted.minerPaused)
        val snap = (m.stage as CloudStage.LiveMonitorDashboard).snapshot
        assertTrue(snap.minerPaused)
        assertTrue(snap.banner!!.contains("15 minutes"))
        m.dispatch(CloudEvent.ToggleMinerPause(now))
        assertFalse(m.persisted.minerPaused)
        m.dispatch(CloudEvent.SwitchNode("node-b"))
        assertEquals("node-b", m.persisted.preferredNodeId)
        assertEquals("node-b", (m.stage as CloudStage.LiveMonitorDashboard).snapshot.preferredNodeId)
    }

    @Test
    fun wipeAndRevokeAtomicallyClearsAndReturnsToRoleSelect() {
        val m = machineAtWizard(CloudRole.NODE)
        completeSteps(m)
        m.dispatch(CloudEvent.DeployFinished(pins()))
        m.dispatch(CloudEvent.ConfirmWipeAndRevoke(now))
        assertTrue(m.stage is CloudStage.RoleSelect)
        assertFalse(m.persisted.deployTokenPresent)
        assertTrue(m.persisted.deploy!!.wiped)
        assertTrue(m.revokeRequested)
        assertNull(m.persisted.role)
    }

    @Test
    fun deleteDeploymentNeedsTokenAndConfirmation() {
        val m = machineAtWizard(CloudRole.MINER)
        completeSteps(m)
        m.dispatch(CloudEvent.DeployFinished(pins()))
        m.dispatch(CloudEvent.DeleteDeployment(confirmed = false))
        assertEquals("confirmation_required", m.lastRejected)
        m.dispatch(CloudEvent.DeleteDeployment(confirmed = true))
        assertTrue(m.deleteDeploymentRequested)
        assertNull(m.persisted.deploy)
        assertNull(m.persisted.pins)
        // after wiping token, delete is rejected
        val m2 = machineAtWizard(CloudRole.MINER)
        completeSteps(m2)
        m2.dispatch(CloudEvent.DeployFinished(pins()))
        m2.dispatch(CloudEvent.WipeDeployToken(now))
        m2.dispatch(CloudEvent.DeleteDeployment(confirmed = true))
        assertEquals("token_required", m2.lastRejected)
    }

    @Test
    fun clearClipboardFlagsRequestAndPauseResumeTracksLifecycle() {
        val m = machineAtTokenEntry()
        m.dispatch(CloudEvent.ClearClipboard)
        assertTrue(m.clipboardClearRequested)
        m.dispatch(CloudEvent.OnPause)
        assertTrue(m.paused)
        m.dispatch(CloudEvent.OnResume)
        assertFalse(m.paused)
    }

    @Test
    fun neonManualArchiveIsRejectedFailClosed() {
        val m = machineAtTokenEntry(CloudRole.NODE)
        m.dispatch(CloudEvent.TokenVerified(cfFp()))
        assertTrue(m.stage is CloudStage.ArchiveStage)
        m.dispatch(CloudEvent.SelectArchive(ArchiveChoice.NEON_MANUAL))
        assertEquals("archive_neon_manual_unavailable", m.lastRejected)
        assertTrue(m.stage is CloudStage.ArchiveStage)
        assertEquals(ArchiveChoice.PURE_CF, m.persisted.archive)
        assertNull(m.persisted.deploy)
    }

    @Test
    fun monitorUpdatedPreservesTokenAndPolicyFields() {
        val m = machineAtWizard(CloudRole.MINER)
        completeSteps(m)
        m.dispatch(CloudEvent.DeployFinished(pins()))
        m.dispatch(CloudEvent.MonitorUpdated(com.lemonz.cloudminer.core.MonitorSnapshot(deployTokenPresent = true, minerPaused = false)))
        val snap = (m.stage as CloudStage.LiveMonitorDashboard).snapshot
        assertEquals(m.persisted.deployTokenPresent, snap.deployTokenPresent)
        assertEquals(m.persisted.minerPaused, snap.minerPaused)
    }

    @Test
    fun backFromRiskWarningReturnsToRoleSelectAndClearsRole() {
        val m = machineAtRoleSelect()
        m.dispatch(CloudEvent.SelectRole(CloudRole.NODE))
        assertTrue(m.stage is CloudStage.RiskWarning)
        assertTrue(m.canGoBack())
        m.dispatch(CloudEvent.Back)
        assertTrue(m.stage is CloudStage.RoleSelect)
        assertNull(m.persisted.role)
    }

    @Test
    fun backFromCloudflareTokenEntryGoesToRiskWarningThenRoleSelect() {
        val m = machineAtTokenEntry(CloudRole.NODE)
        assertTrue(m.stage is CloudStage.TokenEntry)
        m.dispatch(CloudEvent.Back)
        val risk = m.stage as CloudStage.RiskWarning
        assertTrue(risk.agreed) // risk text for the current version is already accepted
        m.dispatch(CloudEvent.Back)
        assertTrue(m.stage is CloudStage.RoleSelect)
        assertNull(m.persisted.role)
    }

    @Test
    fun backFromSupabaseTokenEntryReturnsToArchiveStage() {
        val m = machineAtTokenEntry(CloudRole.NODE)
        m.dispatch(CloudEvent.TokenVerified(cfFp()))
        assertTrue(m.stage is CloudStage.ArchiveStage)
        m.dispatch(CloudEvent.SelectArchive(ArchiveChoice.SUPABASE))
        val te = m.stage as CloudStage.TokenEntry
        assertEquals(CloudProvider.SUPABASE, te.provider)
        m.dispatch(CloudEvent.Back)
        val archive = m.stage as CloudStage.ArchiveStage
        assertEquals(ArchiveChoice.SUPABASE, archive.choice)
    }

    @Test
    fun backFromArchiveStageReturnsToCloudflareTokenEntry() {
        val m = machineAtTokenEntry(CloudRole.NODE)
        m.dispatch(CloudEvent.TokenVerified(cfFp()))
        assertTrue(m.stage is CloudStage.ArchiveStage)
        m.dispatch(CloudEvent.Back)
        val te = m.stage as CloudStage.TokenEntry
        assertEquals(CloudProvider.CLOUDFLARE, te.provider)
        assertEquals(TokenMode.SCOPED_RECOMMENDED, te.mode)
    }

    @Test
    fun backFromNonRunningWizardReturnsToOneStepEarlier() {
        val miner = machineAtWizard(CloudRole.MINER)
        assertTrue(miner.canGoBack())
        miner.dispatch(CloudEvent.Back)
        val minerTokenEntry = miner.stage as CloudStage.TokenEntry
        assertEquals(CloudProvider.CLOUDFLARE, minerTokenEntry.provider)

        val node = machineAtWizard(CloudRole.NODE, ArchiveChoice.PURE_CF)
        node.dispatch(CloudEvent.Back)
        val archive = node.stage as CloudStage.ArchiveStage
        assertEquals(ArchiveChoice.PURE_CF, archive.choice)
    }

    @Test
    fun backDuringRunningDeployIsRejected() {
        val m = machineAtWizard(CloudRole.MINER)
        m.dispatch(CloudEvent.StartDeploy)
        val w = m.stage as CloudStage.LiveDeployWizard
        assertTrue(w.running)
        assertFalse(m.canGoBack())
        m.dispatch(CloudEvent.Back)
        assertEquals("deploy_running", m.lastRejected)
        assertTrue(m.stage is CloudStage.LiveDeployWizard)
        assertTrue((m.stage as CloudStage.LiveDeployWizard).running)
    }

    @Test
    fun backClearsVerifyingFlagOnTokenEntry() {
        val m = machineAtTokenEntry()
        m.dispatch(CloudEvent.SubmitToken)
        assertTrue((m.stage as CloudStage.TokenEntry).verifying)
        m.dispatch(CloudEvent.Back)
        assertTrue(m.stage is CloudStage.RiskWarning)
        m.dispatch(CloudEvent.TokenVerified(cfFp()))
        assertEquals("token_entry_expected", m.lastRejected)
        assertTrue(m.stage is CloudStage.RiskWarning)
    }

    @Test
    fun backIsRejectedOnRootStages() {
        val root = machineAtRoleSelect()
        assertFalse(root.canGoBack())
        root.dispatch(CloudEvent.Back)
        assertEquals("back_not_available", root.lastRejected)
        assertTrue(root.stage is CloudStage.RoleSelect)

        val monitor = machineAtWizard(CloudRole.MINER)
        completeSteps(monitor)
        monitor.dispatch(CloudEvent.DeployFinished(pins()))
        assertTrue(monitor.stage is CloudStage.LiveMonitorDashboard)
        assertFalse(monitor.canGoBack())
        monitor.dispatch(CloudEvent.Back)
        assertEquals("back_not_available", monitor.lastRejected)
        assertTrue(monitor.stage is CloudStage.LiveMonitorDashboard)
    }

    @Test
    fun fullAccessModeStillAcceptsVerifiedCloudflareToken() {
        val m = machineAtTokenEntry(CloudRole.MINER)
        m.dispatch(CloudEvent.SetTokenMode(TokenMode.FULL_ACCESS_ACK))
        m.dispatch(CloudEvent.SetFullAccessAck(true))
        assertTrue(m.submitEnabled())
        m.dispatch(CloudEvent.SubmitToken)
        assertTrue((m.stage as CloudStage.TokenEntry).verifying)
        m.dispatch(CloudEvent.TokenVerified(cfFp()))
        assertTrue(m.stage is CloudStage.LiveDeployWizard)
    }

    // ---- Reconnect existing deployment + Switch deployment (#13143) ------------------
    private val reconnectNode = "https://lec-node.lec-abcd.workers.dev"
    private val reconnectMiner = "https://lec-cloud-miner.lec-abcd.workers.dev"

    @Test
    fun reconnectExistingFromRoleSelectWithoutTokenOpensMonitorAndDerivesRole() {
        val both = machineAtRoleSelect()
        both.dispatch(CloudEvent.ReconnectExisting(reconnectNode, reconnectMiner))
        assertTrue(both.stage is CloudStage.LiveMonitorDashboard)
        assertEquals(CloudRole.BOTH, both.persisted.role)
        assertEquals(reconnectNode, both.persisted.pins!!.nodeUrl)
        assertEquals(reconnectMiner, both.persisted.pins!!.minerUrl)
        assertEquals(null, both.persisted.deploy)
        assertEquals(false, both.persisted.deployTokenPresent)

        val nodeOnly = machineAtRoleSelect()
        nodeOnly.dispatch(CloudEvent.ReconnectExisting(reconnectNode, ""))
        assertEquals(CloudRole.NODE, nodeOnly.persisted.role)
        assertTrue(nodeOnly.stage is CloudStage.LiveMonitorDashboard)
        assertEquals(null, nodeOnly.persisted.pins!!.minerUrl)

        val minerOnly = machineAtRoleSelect()
        minerOnly.dispatch(CloudEvent.ReconnectExisting("", reconnectMiner))
        assertEquals(CloudRole.MINER, minerOnly.persisted.role)
        assertTrue(minerOnly.stage is CloudStage.LiveMonitorDashboard)
        assertEquals(null, minerOnly.persisted.pins!!.nodeUrl)
        // monitor budget estimate matches the derived role
        val snap = (minerOnly.stage as CloudStage.LiveMonitorDashboard).snapshot
        assertEquals(CloudRole.MINER, snap.budget!!.role)
    }

    @Test
    fun reconnectExistingRejectsInvalidOrNonWorkersDevUrls() {
        val m = machineAtRoleSelect()
        m.dispatch(CloudEvent.ReconnectExisting("http://lec-node.lec-abcd.workers.dev", ""))
        assertTrue(m.stage is CloudStage.RoleSelect)
        assertTrue(m.lastRejected!!.startsWith("reconnect_invalid:"))
        m.dispatch(CloudEvent.ReconnectExisting("https://evil.example.com", ""))
        assertTrue(m.stage is CloudStage.RoleSelect)
        assertTrue(m.lastRejected!!.startsWith("reconnect_invalid:"))
        m.dispatch(CloudEvent.ReconnectExisting("", ""))
        assertTrue(m.stage is CloudStage.RoleSelect)
        assertTrue(m.lastRejected!!.startsWith("reconnect_invalid:"))
    }

    @Test
    fun reconnectPersistsAcrossReloadWithoutTokenOrRiskAck() {
        val m = machineAtRoleSelect()
        m.dispatch(CloudEvent.ReconnectExisting(reconnectNode, reconnectMiner))
        val persisted = m.persisted
        val reloaded = OnboardingStateMachine()
        reloaded.dispatch(CloudEvent.Loaded(persisted))
        assertTrue(reloaded.stage is CloudStage.LiveMonitorDashboard)
        assertEquals(CloudRole.BOTH, reloaded.persisted.role)
        assertEquals(reconnectNode, reloaded.persisted.pins!!.nodeUrl)
    }

    @Test
    fun reconnectRejectedOutsideRoleSelect() {
        val m = machineAtWizard(CloudRole.MINER)
        m.dispatch(CloudEvent.ReconnectExisting(reconnectMiner, ""))
        assertEquals("role_select_expected", m.lastRejected)
        assertTrue(m.stage is CloudStage.LiveDeployWizard)
    }

    @Test
    fun switchDeploymentReturnsToRoleSelectAndClearsReconnectPins() {
        val m = machineAtRoleSelect()
        m.dispatch(CloudEvent.ReconnectExisting(reconnectNode, ""))
        assertTrue(m.stage is CloudStage.LiveMonitorDashboard)
        m.dispatch(CloudEvent.SwitchDeployment)
        assertTrue(m.stage is CloudStage.RoleSelect)
        assertEquals(null, m.persisted.role)
        assertEquals(null, m.persisted.pins)
        assertEquals(null, m.persisted.deploy)
        assertEquals(false, m.persisted.deployTokenPresent)
    }

    @Test
    fun switchDeploymentRejectedOutsideMonitor() {
        val m = machineAtRoleSelect()
        m.dispatch(CloudEvent.SwitchDeployment)
        assertEquals("monitor_expected", m.lastRejected)
        assertTrue(m.stage is CloudStage.RoleSelect)
    }

    @Test
    fun minerRoleForcesPureCfArchiveEvenIfSupabaseWasSavedBefore() {
        val m = OnboardingStateMachine()
        m.dispatch(
            CloudEvent.Loaded(
                OnboardingPersisted(
                    riskAck = RiskAck(RISK_ACK_VERSION, now),
                    archive = ArchiveChoice.SUPABASE,
                    supabaseProjectRef = CloudTestSupport.PROJECT_REF,
                ),
            ),
        )
        m.dispatch(CloudEvent.SelectRole(CloudRole.MINER))
        assertEquals(ArchiveChoice.PURE_CF, m.persisted.archive)
        m.dispatch(CloudEvent.TokenVerified(cfFp()))
        val w = m.stage as CloudStage.LiveDeployWizard
        assertEquals(ArchiveChoice.PURE_CF, w.plan.archive)
        assertEquals("miner-do", w.plan.id)
        assertFalse(w.plan.steps.contains(DeployStep.MIGRATE))
    }

    // ---- Phase 21C: A-15 token presence sync + Classic Pool Mode opt-in gate ----

    @Test
    fun switchDeploymentPreservesTokenPresenceUntilViewModelResyncs() {
        val m = OnboardingStateMachine()
        m.dispatch(
            CloudEvent.Loaded(
                OnboardingPersisted(
                    riskAck = RiskAck(RISK_ACK_VERSION, now),
                    role = CloudRole.MINER,
                    deploy = DeployRecord(
                        planId = "miner-do",
                        role = CloudRole.MINER,
                        archive = ArchiveChoice.PURE_CF,
                        steps = DeployPlan.forRole(CloudRole.MINER, ArchiveChoice.PURE_CF).steps
                            .map { StepRecord(it, StepState.DONE("ok")) },
                        completed = true,
                    ),
                    deployTokenPresent = true,
                ),
            ),
        )
        assertTrue(m.stage is CloudStage.LiveMonitorDashboard)
        m.dispatch(CloudEvent.SwitchDeployment)
        assertTrue(m.stage is CloudStage.RoleSelect)
        assertTrue(m.persisted.deployTokenPresent)
        // VM re-syncs against TokenStore.hasDeployToken() after the transition.
        m.dispatch(CloudEvent.SetDeployTokenPresent(false))
        assertFalse(m.persisted.deployTokenPresent)
        m.dispatch(CloudEvent.SetDeployTokenPresent(true))
        assertTrue(m.persisted.deployTokenPresent)
    }

    @Test
    fun setDeployTokenPresentKeepsMonitorSnapshotConsistent() {
        val m = machineAtRoleSelect()
        m.dispatch(CloudEvent.ReconnectExisting(reconnectMiner, ""))
        assertFalse(m.persisted.deployTokenPresent)
        val snapBefore = (m.stage as CloudStage.LiveMonitorDashboard).snapshot
        assertFalse(snapBefore.deployTokenPresent)
        m.dispatch(CloudEvent.SetDeployTokenPresent(true))
        assertTrue(m.persisted.deployTokenPresent)
        assertTrue((m.stage as CloudStage.LiveMonitorDashboard).snapshot.deployTokenPresent)
    }

    @Test
    fun legacyPoolGateRequiresExactAckAndDefaultsOff() {
        val m = OnboardingStateMachine()
        m.dispatch(CloudEvent.Loaded(OnboardingPersisted()))
        assertFalse(m.persisted.legacyPoolEnabled)
        assertNull(m.persisted.legacyPoolAckVersion)

        m.dispatch(CloudEvent.SetLegacyPool(true, "wrong-ack"))
        assertEquals("legacy_ack_required", m.lastRejected)
        assertFalse(m.persisted.legacyPoolEnabled)

        m.dispatch(CloudEvent.SetLegacyPool(true, LEGACY_POOL_ACK_VERSION))
        assertNull(m.lastRejected)
        assertTrue(m.persisted.legacyPoolEnabled)
        assertEquals(LEGACY_POOL_ACK_VERSION, m.persisted.legacyPoolAckVersion)

        m.dispatch(CloudEvent.SetLegacyPool(false, null))
        assertFalse(m.persisted.legacyPoolEnabled)
        assertNull(m.persisted.legacyPoolAckVersion)
    }

    @Test
    fun switchDeploymentPreservesLegacyPoolOptIn() {
        val m = machineAtRoleSelect()
        m.dispatch(CloudEvent.ReconnectExisting(reconnectMiner, ""))
        m.dispatch(CloudEvent.SetLegacyPool(true, LEGACY_POOL_ACK_VERSION))
        m.dispatch(CloudEvent.SwitchDeployment)
        assertTrue(m.stage is CloudStage.RoleSelect)
        assertTrue(m.persisted.legacyPoolEnabled)
        assertEquals(LEGACY_POOL_ACK_VERSION, m.persisted.legacyPoolAckVersion)
    }
}
