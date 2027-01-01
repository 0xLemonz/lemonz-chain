package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.HeadlineTone
import com.lemonz.cloudminer.core.HomeHeadlineKey
import com.lemonz.cloudminer.core.OrbMood
import com.lemonz.cloudminer.core.OrbStage
import com.lemonz.cloudminer.core.homeHeadlineFa
import com.lemonz.cloudminer.core.homeHeadlineFor
import com.lemonz.cloudminer.core.orbMoodFor
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Phase 21B — pure Orb mood + Home headline mapping (blueprint §3.6 / §7.1). */
class OrbMoodTest {
    @Test
    fun offlineAlwaysWinsAndErrorCodeIsError() {
        assertEquals(OrbMood.OFFLINE, orbMoodFor(offline = true, hasMiner = true, errorCode = "E-0706"))
        assertEquals(OrbMood.ERROR, orbMoodFor(hasMiner = true, errorCode = "E-0706"))
    }

    @Test
    fun pausedMinerIsPausedBeforeStageRules() {
        assertEquals(OrbMood.PAUSED, orbMoodFor(hasMiner = true, paused = true))
        // A paused node-only role is not "miner paused".
        assertEquals(OrbMood.LIVE, orbMoodFor(hasMiner = false, hasNode = true, paused = true))
    }

    @Test
    fun onboardingStagesMapToDeployingAndBooting() {
        assertEquals(OrbMood.DEPLOYING, orbMoodFor(stage = OrbStage.DEPLOYING, hasMiner = true))
        assertEquals(OrbMood.BOOTING, orbMoodFor(stage = OrbStage.BOOTING, hasMiner = true))
    }

    @Test
    fun liveMonitorMoodsFollowRoleAndState() {
        assertEquals(OrbMood.MINING, orbMoodFor(stage = OrbStage.MONITOR, hasMiner = true, hasNode = false))
        assertEquals(OrbMood.LIVE, orbMoodFor(stage = OrbStage.MONITOR, hasMiner = false, hasNode = true))
        assertEquals(OrbMood.FINALIZING, orbMoodFor(stage = OrbStage.MONITOR, hasMiner = false, hasNode = true, finalizing = true))
        assertEquals(OrbMood.WARN, orbMoodFor(stage = OrbStage.MONITOR, hasMiner = true, registryOk = false))
        assertEquals(OrbMood.SLEEPING, orbMoodFor(stage = OrbStage.MONITOR, hasMiner = false, hasNode = false))
    }

    @Test
    fun coldIsolateRegistryNullIsCalmReadyForNextCronNeverAWarning() {
        val h = homeHeadlineFor(hasMiner = true, registryOk = null, height = 1L)
        assertEquals(HomeHeadlineKey.READY_FOR_NEXT_CRON, h.key)
        assertEquals(HeadlineTone.NEUTRAL, h.tone)
        assertNotEquals(HeadlineTone.WARN, h.tone)
        assertTrue(homeHeadlineFa(h.key).contains("آمادهٔ کرون بعدی"))
    }

    @Test
    fun registryFalseIsAmberWarningHeadline() {
        val h = homeHeadlineFor(hasMiner = true, registryOk = false, height = 1L)
        assertEquals(HomeHeadlineKey.REGISTRY_FAILED, h.key)
        assertEquals(HeadlineTone.WARN, h.tone)
    }

    @Test
    fun registryTrueIsVerifiedOkHeadline() {
        val h = homeHeadlineFor(hasMiner = true, registryOk = true, height = 1L)
        assertEquals(HomeHeadlineKey.REGISTRY_VERIFIED, h.key)
        assertEquals(HeadlineTone.OK, h.tone)
    }

    @Test
    fun offlineErrorPausedAndEmptyChainHeadlines() {
        assertEquals(HomeHeadlineKey.OFFLINE, homeHeadlineFor(offline = true, height = 1L).key)
        assertEquals(HeadlineTone.NEUTRAL, homeHeadlineFor(offline = true, height = 1L).tone)
        assertEquals(HomeHeadlineKey.ERROR, homeHeadlineFor(errorCode = "E-0706", height = 1L).key)
        assertEquals(HeadlineTone.ERROR, homeHeadlineFor(errorCode = "E-0706", height = 1L).tone)
        assertEquals(HomeHeadlineKey.MINER_PAUSED, homeHeadlineFor(paused = true, hasMiner = true, height = 1L).key)
        assertEquals(HomeHeadlineKey.WAITING_FIRST_RESPONSE, homeHeadlineFor(registryOk = null, height = 0L).key)
        assertEquals(HomeHeadlineKey.REGISTRY_VERIFIED, homeHeadlineFor(registryOk = true, height = 0L).key)
    }
}
