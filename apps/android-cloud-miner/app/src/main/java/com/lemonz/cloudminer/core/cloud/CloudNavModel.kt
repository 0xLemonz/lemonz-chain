package com.lemonz.cloudminer.core

/**
 * Phase 21B — pure navigation model for the approved 3-tab shell:
 * Floating Pill Bottom Nav (`Home / My Cloud / Vault & Security`) with capsule segments
 * `Node / Miner / Shield` inside `My Cloud` (blueprint §2.2).
 *
 * Legacy `lec-pool` tabs are NOT part of the top tabs or the segments; they only become
 * reachable after an explicit two-step opt-in ([LegacyPoolGate], default OFF).
 */
enum class AppTab(val wire: String) {
    HOME("home"),
    MY_CLOUD("my_cloud"),
    VAULT_SECURITY("vault_security"),
}

enum class MyCloudSection(val wire: String, val label: String) {
    NODE("node", "Node"),
    MINER("miner", "Miner"),
    SHIELD("shield", "Shield"),
}

enum class LegacyTab(val wire: String) {
    DASHBOARD("dashboard"),
    LEASES("leases"),
    PAYOUTS("payouts"),
    SECURITY("security"),
}

/** Acknowledgement text version required before Classic Pool Mode can be enabled. */
const val LEGACY_POOL_ACK_VERSION: String = "pool-opt-in-v1"

object CloudNavModel {
    /** Always exactly three top tabs, independent of the role. */
    fun visibleTopTabs(): List<AppTab> = listOf(AppTab.HOME, AppTab.MY_CLOUD, AppTab.VAULT_SECURITY)

    /** Role-scoped `My Cloud` segments (null role → no segments). */
    fun visibleSections(role: CloudRole?): List<MyCloudSection> = when (role) {
        CloudRole.MINER -> listOf(MyCloudSection.MINER, MyCloudSection.SHIELD)
        CloudRole.NODE -> listOf(MyCloudSection.NODE, MyCloudSection.SHIELD)
        CloudRole.BOTH -> listOf(MyCloudSection.NODE, MyCloudSection.MINER, MyCloudSection.SHIELD)
        null -> emptyList()
    }

    /** Legacy `lec-pool` pages live only behind [LegacyPoolGate], never in the main nav. */
    fun legacyTabs(): List<LegacyTab> = LegacyTab.entries.toList()
}

/**
 * Explicit opt-in gate for `Classic Pool Mode (lec-pool)`. Off by default; enabling
 * requires the exact [LEGACY_POOL_ACK_VERSION] acknowledgement. `MinerViewModel` / the old
 * `lec-pool` network client must only be created while [isActive] is true.
 */
data class LegacyPoolGate(
    val enabled: Boolean = false,
    val ackVersion: String? = null,
) {
    fun isActive(): Boolean = enabled && ackVersion == LEGACY_POOL_ACK_VERSION

    companion object {
        val DEFAULT = LegacyPoolGate()

        fun enable(gate: LegacyPoolGate, ackVersion: String): LegacyPoolGate =
            if (ackVersion == LEGACY_POOL_ACK_VERSION) {
                gate.copy(enabled = true, ackVersion = ackVersion)
            } else {
                gate
            }

        fun disable(gate: LegacyPoolGate): LegacyPoolGate = gate.copy(enabled = false, ackVersion = null)
    }
}
