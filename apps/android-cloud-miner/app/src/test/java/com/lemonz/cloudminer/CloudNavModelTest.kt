package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.AppTab
import com.lemonz.cloudminer.core.CloudNavModel
import com.lemonz.cloudminer.core.CloudRole
import com.lemonz.cloudminer.core.LEGACY_POOL_ACK_VERSION
import com.lemonz.cloudminer.core.LegacyPoolGate
import com.lemonz.cloudminer.core.LegacyTab
import com.lemonz.cloudminer.core.MyCloudSection
import com.lemonz.cloudminer.core.OnboardingPersisted
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Phase 21B — 3-tab Floating Pill nav model + My Cloud segments + legacy opt-in gate. */
class CloudNavModelTest {
    @Test
    fun visibleTopTabsIsAlwaysTheThreeApprovedTabs() {
        assertEquals(listOf(AppTab.HOME, AppTab.MY_CLOUD, AppTab.VAULT_SECURITY), CloudNavModel.visibleTopTabs())
        assertEquals(3, CloudNavModel.visibleTopTabs().distinct().size)
        assertEquals(3, AppTab.entries.size)
        assertFalse(CloudNavModel.visibleTopTabs().any { it.name.contains("LEGACY") })
    }

    @Test
    fun visibleSectionsAreRoleScoped() {
        assertEquals(listOf(MyCloudSection.MINER, MyCloudSection.SHIELD), CloudNavModel.visibleSections(CloudRole.MINER))
        assertEquals(listOf(MyCloudSection.NODE, MyCloudSection.SHIELD), CloudNavModel.visibleSections(CloudRole.NODE))
        assertEquals(
            listOf(MyCloudSection.NODE, MyCloudSection.MINER, MyCloudSection.SHIELD),
            CloudNavModel.visibleSections(CloudRole.BOTH),
        )
        assertEquals(emptyList<MyCloudSection>(), CloudNavModel.visibleSections(null))
    }

    @Test
    fun legacyGateIsOffByDefault() {
        val gate = LegacyPoolGate.DEFAULT
        assertFalse(gate.enabled)
        assertNull(gate.ackVersion)
        assertFalse(gate.isActive())
        assertFalse(LegacyPoolGate().isActive())
    }

    @Test
    fun enablingLegacyPoolRequiresTheExactAckVersion() {
        val wrong = LegacyPoolGate.enable(LegacyPoolGate.DEFAULT, "wrong-version")
        assertFalse(wrong.enabled)
        assertFalse(wrong.isActive())

        val ok = LegacyPoolGate.enable(LegacyPoolGate.DEFAULT, LEGACY_POOL_ACK_VERSION)
        assertTrue(ok.enabled)
        assertTrue(ok.isActive())
        assertEquals(LEGACY_POOL_ACK_VERSION, ok.ackVersion)

        val off = LegacyPoolGate.disable(ok)
        assertFalse(off.enabled)
        assertFalse(off.isActive())
    }

    @Test
    fun legacyTabsNeverAppearInTopTabsOrSections() {
        assertEquals(4, CloudNavModel.legacyTabs().size)
        assertEquals(
            listOf(LegacyTab.DASHBOARD, LegacyTab.LEASES, LegacyTab.PAYOUTS, LegacyTab.SECURITY),
            CloudNavModel.legacyTabs(),
        )
        val topNames = CloudNavModel.visibleTopTabs().map { it.name }
        assertFalse(topNames.contains("LEASES"))
        assertFalse(topNames.contains("PAYOUTS"))
        assertFalse(topNames.contains("DASHBOARD"))
        assertFalse(topNames.contains("SECURITY"))
    }

    @Test
    fun onboardingPersistedDefaultsLegacyPoolOff() {
        val p = OnboardingPersisted()
        assertFalse(p.legacyPoolEnabled)
        assertNull(p.legacyPoolAckVersion)
    }
}
