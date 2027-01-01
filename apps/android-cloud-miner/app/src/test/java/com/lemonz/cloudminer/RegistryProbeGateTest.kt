package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.RegistryProbeGate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Phase 21B — 60 s cooldown for the explicit registry probe (`?refresh=1`). */
class RegistryProbeGateTest {
    @Test
    fun firstProbeIsAllowed() {
        val gate = RegistryProbeGate()
        assertTrue(gate.canProbe(1_000L))
        assertEquals(0L, gate.remainingMs(1_000L))
    }

    @Test
    fun secondProbeWithinCooldownIsRejected() {
        val gate = RegistryProbeGate()
        gate.markProbed(1_000L)
        assertFalse(gate.canProbe(1_000L))
        assertFalse(gate.canProbe(30_000L))
        assertFalse(gate.canProbe(60_999L))
        assertEquals(30_000L, gate.remainingMs(31_000L))
        assertEquals(1L, gate.remainingMs(60_999L))
    }

    @Test
    fun probeIsAllowedAgainAfterSixtySeconds() {
        val gate = RegistryProbeGate()
        gate.markProbed(1_000L)
        assertTrue(gate.canProbe(61_000L))
        assertEquals(0L, gate.remainingMs(61_000L))
        assertTrue(gate.canProbe(61_001L))
    }

    @Test
    fun clockRollbackDoesNotLockTheOperatorOut() {
        val gate = RegistryProbeGate()
        gate.markProbed(1_000_000L)
        assertTrue(gate.canProbe(500_000L))
        assertEquals(0L, gate.remainingMs(500_000L))
        gate.markProbed(500_000L)
        assertFalse(gate.canProbe(500_001L))
        assertTrue(gate.canProbe(560_000L))
    }

    @Test
    fun customCooldownAndReset() {
        val gate = RegistryProbeGate(cooldownMs = 5_000L)
        gate.markProbed(100L)
        assertFalse(gate.canProbe(5_099L))
        assertTrue(gate.canProbe(5_100L))
        gate.reset()
        assertTrue(gate.canProbe(100L)
            && gate.remainingMs(100L) == 0L)
    }

    @Test
    fun cooldownConstantIsSixtySeconds() {
        assertEquals(60_000L, RegistryProbeGate.COOLDOWN_MS)
    }
}
