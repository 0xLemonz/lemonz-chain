package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.LeaseEvent
import com.lemonz.cloudminer.core.LeaseState
import com.lemonz.cloudminer.core.LeaseStateMachine
import org.junit.Assert.assertEquals
import org.junit.Test

class LeaseStateMachineTest {
    private fun activeMachine(): LeaseStateMachine {
        val m = LeaseStateMachine()
        m.transition(LeaseEvent.BeginAuth)
        m.transition(LeaseEvent.AuthSucceeded)
        m.transition(LeaseEvent.RequestLease)
        m.transition(LeaseEvent.LeaseGranted)
        assertEquals(LeaseState.LEASE_ACTIVE, m.state)
        return m
    }

    @Test
    fun authAndLeaseHappyPath() {
        val m = LeaseStateMachine()
        assertEquals(LeaseState.SIGNED_OUT, m.state)
        m.transition(LeaseEvent.BeginAuth)
        assertEquals(LeaseState.AUTHENTICATING, m.state)
        m.transition(LeaseEvent.AuthSucceeded)
        assertEquals(LeaseState.READY, m.state)
        m.transition(LeaseEvent.RequestLease)
        assertEquals(LeaseState.LEASE_REQUESTED, m.state)
        // Illegal event is ignored.
        m.transition(LeaseEvent.PayoutFinalized)
        assertEquals(LeaseState.LEASE_REQUESTED, m.state)
        m.transition(LeaseEvent.LeaseGranted)
        assertEquals(LeaseState.LEASE_ACTIVE, m.state)
        m.transition(LeaseEvent.HeartbeatDegraded)
        assertEquals(LeaseState.LEASE_DEGRADED, m.state)
        m.transition(LeaseEvent.HeartbeatOk)
        assertEquals(LeaseState.LEASE_ACTIVE, m.state)
        m.transition(LeaseEvent.StopRequested)
        assertEquals(LeaseState.LEASE_STOPPING, m.state)
        m.transition(LeaseEvent.LeaseStopped)
        assertEquals(LeaseState.LEASE_STOPPED, m.state)
        // Can request a new lease after stop.
        m.transition(LeaseEvent.RequestLease)
        assertEquals(LeaseState.LEASE_REQUESTED, m.state)
        m.transition(LeaseEvent.LeaseRejected)
        assertEquals(LeaseState.READY, m.state)
    }

    @Test
    fun authFailureBlocksUntilRetry() {
        val m = LeaseStateMachine()
        m.transition(LeaseEvent.BeginAuth)
        m.transition(LeaseEvent.AuthFailed)
        assertEquals(LeaseState.BLOCKED_AUTH, m.state)
        m.transition(LeaseEvent.RequestLease)
        assertEquals(LeaseState.BLOCKED_AUTH, m.state)
        m.transition(LeaseEvent.BeginAuth)
        m.transition(LeaseEvent.AuthSucceeded)
        assertEquals(LeaseState.READY, m.state)
    }

    @Test
    fun blockedTransportRemembersResumeState() {
        val m = activeMachine()
        m.transition(LeaseEvent.TransportBlocked)
        assertEquals(LeaseState.BLOCKED_TRANSPORT, m.state)
        // While blocked no other transition is accepted.
        m.transition(LeaseEvent.StopRequested)
        m.transition(LeaseEvent.PayoutRequested)
        assertEquals(LeaseState.BLOCKED_TRANSPORT, m.state)
        m.transition(LeaseEvent.TransportRestored)
        assertEquals(LeaseState.LEASE_ACTIVE, m.state)
    }

    @Test
    fun payoutUnknownNeverAutoRetries() {
        val m = activeMachine()
        m.transition(LeaseEvent.PayoutRequested)
        assertEquals(LeaseState.PAYOUT_QUEUED, m.state)
        m.transition(LeaseEvent.PayoutBroadcast)
        assertEquals(LeaseState.PAYOUT_BROADCAST, m.state)
        m.transition(LeaseEvent.PayoutFailedUnknown)
        assertEquals(LeaseState.PAYOUT_UNKNOWN, m.state)
        // No auto-retry / no new payout while unknown.
        m.transition(LeaseEvent.PayoutRequested)
        assertEquals(LeaseState.PAYOUT_UNKNOWN, m.state)
        m.transition(LeaseEvent.PayoutBroadcast)
        assertEquals(LeaseState.PAYOUT_UNKNOWN, m.state)
        // Explicit re-sync returns to active lease.
        m.transition(LeaseEvent.PayoutSynced)
        assertEquals(LeaseState.LEASE_ACTIVE, m.state)
    }

    @Test
    fun payoutFinalizedReachesPaid() {
        val m = activeMachine()
        m.transition(LeaseEvent.PayoutRequested)
        m.transition(LeaseEvent.PayoutBroadcast)
        m.transition(LeaseEvent.PayoutFinalized)
        assertEquals(LeaseState.PAID, m.state)
        m.transition(LeaseEvent.PayoutSynced)
        assertEquals(LeaseState.LEASE_ACTIVE, m.state)
    }

    @Test
    fun addressChangeRequires24hCooldown() {
        val m = activeMachine()
        val now = 1_800_000_000L
        m.transition(LeaseEvent.AddressChangeRequested(now, now + 86_400))
        assertEquals(LeaseState.ADDRESS_CHANGE_PENDING, m.state)
        // Before effective_at the confirmation is ignored.
        m.transition(LeaseEvent.AddressChangeConfirmed(now + 86_399))
        assertEquals(LeaseState.ADDRESS_CHANGE_PENDING, m.state)
        // At effective_at it returns to the previous lease state.
        m.transition(LeaseEvent.AddressChangeConfirmed(now + 86_400))
        assertEquals(LeaseState.LEASE_ACTIVE, m.state)
    }

    @Test
    fun signOutResetsOnlyWhenNotBlocked() {
        val m = activeMachine()
        m.transition(LeaseEvent.SignOut)
        assertEquals(LeaseState.SIGNED_OUT, m.state)
        m.transition(LeaseEvent.TransportBlocked)
        m.transition(LeaseEvent.SignOut)
        assertEquals(LeaseState.BLOCKED_TRANSPORT, m.state)
    }
}
