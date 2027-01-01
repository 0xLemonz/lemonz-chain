package com.lemonz.cloudminer.core

/**
 * Phase 21B — 60-second cooldown gate for the operator-triggered registry probe
 * (`GET <miner>/status?refresh=1`, see `CloudMonitor.fetchMinerStatus(..., refreshRegistry)`).
 *
 * Pure Kotlin (JVM-tested). The gate only throttles an explicit "بررسی همین حالا" tap; the
 * normal 30 s poll never uses `refresh=1` and is not affected by this gate.
 */
class RegistryProbeGate(private val cooldownMs: Long = COOLDOWN_MS) {
    private var lastProbeAtMs: Long? = null

    /** First probe is always allowed; a second one is allowed after [cooldownMs]. */
    fun canProbe(nowMs: Long): Boolean {
        val last = lastProbeAtMs ?: return true
        // A backwards clock (time sync / manual change) must never lock the operator out.
        if (nowMs < last) return true
        return nowMs - last >= cooldownMs
    }

    /** Records a probe attempt at [nowMs]. */
    fun markProbed(nowMs: Long) {
        lastProbeAtMs = nowMs
    }

    /** Milliseconds until the next allowed probe (0 when allowed now). */
    fun remainingMs(nowMs: Long): Long {
        val last = lastProbeAtMs ?: return 0L
        if (nowMs <= last) return 0L
        val elapsed = nowMs - last
        return if (elapsed >= cooldownMs) 0L else cooldownMs - elapsed
    }

    /** Clears the gate (e.g. when leaving the monitor). */
    fun reset() {
        lastProbeAtMs = null
    }

    companion object {
        const val COOLDOWN_MS: Long = 60_000L
    }
}
