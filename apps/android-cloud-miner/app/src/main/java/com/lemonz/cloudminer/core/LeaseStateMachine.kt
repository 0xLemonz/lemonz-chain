package com.lemonz.cloudminer.core

/**
 * Client-side lease/payout state machine (Blueprint §8.6.5).
 *
 * Design rules:
 * * `BLOCKED_TRANSPORT` is entered from ANY state on pin/config failure and remembers the
 *   state to resume once transport is restored — fail-closed, never a silent retry.
 * * `PAYOUT_UNKNOWN` is terminal until the user re-syncs (`SyncRequested`): the client
 *   never blindly re-broadcasts a payout that may already have hit the mempool.
 * * `ADDRESS_CHANGE_PENDING` cannot be cleared before `effectiveAt` (24 h cooldown).
 */
enum class LeaseState {
    SIGNED_OUT,
    AUTHENTICATING,
    READY,
    LEASE_REQUESTED,
    LEASE_ACTIVE,
    LEASE_DEGRADED,
    LEASE_STOPPING,
    LEASE_STOPPED,
    PAYOUT_QUEUED,
    PAYOUT_BROADCAST,
    PAID,
    PAYOUT_UNKNOWN,
    ADDRESS_CHANGE_PENDING,
    BLOCKED_AUTH,
    BLOCKED_TRANSPORT,
}

sealed class LeaseEvent {
    data object BeginAuth : LeaseEvent()
    data object AuthSucceeded : LeaseEvent()
    data object AuthFailed : LeaseEvent()
    data object RequestLease : LeaseEvent()
    data object LeaseGranted : LeaseEvent()
    data object LeaseRejected : LeaseEvent()
    data object HeartbeatOk : LeaseEvent()
    data object HeartbeatDegraded : LeaseEvent()
    data object StopRequested : LeaseEvent()
    data object LeaseStopped : LeaseEvent()
    data object PayoutRequested : LeaseEvent()
    data object PayoutBroadcast : LeaseEvent()
    data object PayoutFinalized : LeaseEvent()
    data object PayoutFailedUnknown : LeaseEvent()
    data object PayoutSynced : LeaseEvent()
    data class AddressChangeRequested(val nowSeconds: Long, val effectiveAt: Long) : LeaseEvent()
    data class AddressChangeConfirmed(val nowSeconds: Long) : LeaseEvent()
    data object TransportBlocked : LeaseEvent()
    data object TransportRestored : LeaseEvent()
    data object SignOut : LeaseEvent()
}

class LeaseStateMachine(initial: LeaseState = LeaseState.SIGNED_OUT) {
    var state: LeaseState = initial
        private set

    private var resumeState: LeaseState? = null
    private var addressChangeEffectiveAt: Long = 0L
    private var addressChangeReturn: LeaseState = LeaseState.READY
    private var payoutReturn: LeaseState = LeaseState.READY

    val history: MutableList<LeaseState> = mutableListOf(initial)

    fun transition(event: LeaseEvent): LeaseState {
        if (event is LeaseEvent.TransportBlocked && state != LeaseState.BLOCKED_TRANSPORT) {
            resumeState = state
            move(LeaseState.BLOCKED_TRANSPORT)
            return state
        }
        if (event is LeaseEvent.TransportRestored) {
            if (state == LeaseState.BLOCKED_TRANSPORT) {
                move(resumeState ?: LeaseState.SIGNED_OUT)
                resumeState = null
            }
            return state
        }
        val next: LeaseState? = when (event) {
            is LeaseEvent.BeginAuth ->
                if (state == LeaseState.SIGNED_OUT || state == LeaseState.BLOCKED_AUTH || state == LeaseState.READY) LeaseState.AUTHENTICATING else null
            is LeaseEvent.AuthSucceeded ->
                if (state == LeaseState.AUTHENTICATING) LeaseState.READY else null
            is LeaseEvent.AuthFailed ->
                if (state == LeaseState.AUTHENTICATING || state == LeaseState.READY) LeaseState.BLOCKED_AUTH else null
            is LeaseEvent.RequestLease ->
                if (state == LeaseState.READY || state == LeaseState.LEASE_STOPPED) LeaseState.LEASE_REQUESTED else null
            is LeaseEvent.LeaseGranted ->
                if (state == LeaseState.LEASE_REQUESTED) LeaseState.LEASE_ACTIVE else null
            is LeaseEvent.LeaseRejected ->
                if (state == LeaseState.LEASE_REQUESTED) LeaseState.READY else null
            is LeaseEvent.HeartbeatOk ->
                if (state == LeaseState.LEASE_DEGRADED) LeaseState.LEASE_ACTIVE else null
            is LeaseEvent.HeartbeatDegraded ->
                if (state == LeaseState.LEASE_ACTIVE) LeaseState.LEASE_DEGRADED else null
            is LeaseEvent.StopRequested ->
                if (state == LeaseState.LEASE_ACTIVE || state == LeaseState.LEASE_DEGRADED) LeaseState.LEASE_STOPPING else null
            is LeaseEvent.LeaseStopped ->
                if (state == LeaseState.LEASE_STOPPING) LeaseState.LEASE_STOPPED else null
            is LeaseEvent.PayoutRequested ->
                if (state == LeaseState.LEASE_ACTIVE || state == LeaseState.LEASE_DEGRADED || state == LeaseState.READY) {
                    payoutReturn = if (state == LeaseState.READY) LeaseState.READY else LeaseState.LEASE_ACTIVE
                    LeaseState.PAYOUT_QUEUED
                } else null
            is LeaseEvent.PayoutBroadcast ->
                if (state == LeaseState.PAYOUT_QUEUED) LeaseState.PAYOUT_BROADCAST else null
            is LeaseEvent.PayoutFinalized ->
                if (state == LeaseState.PAYOUT_BROADCAST) LeaseState.PAID else null
            is LeaseEvent.PayoutFailedUnknown ->
                if (state == LeaseState.PAYOUT_QUEUED || state == LeaseState.PAYOUT_BROADCAST) LeaseState.PAYOUT_UNKNOWN else null
            is LeaseEvent.PayoutSynced ->
                if (state == LeaseState.PAYOUT_UNKNOWN || state == LeaseState.PAID) payoutReturn else null
            is LeaseEvent.AddressChangeRequested -> {
                if (state == LeaseState.READY || state == LeaseState.LEASE_ACTIVE || state == LeaseState.LEASE_DEGRADED) {
                    addressChangeReturn = state
                    addressChangeEffectiveAt = event.effectiveAt
                    LeaseState.ADDRESS_CHANGE_PENDING
                } else null
            }
            is LeaseEvent.AddressChangeConfirmed ->
                if (state == LeaseState.ADDRESS_CHANGE_PENDING && event.nowSeconds >= addressChangeEffectiveAt) {
                    addressChangeReturn
                } else null
            is LeaseEvent.SignOut ->
                if (state != LeaseState.BLOCKED_TRANSPORT) LeaseState.SIGNED_OUT else null
            is LeaseEvent.TransportBlocked, is LeaseEvent.TransportRestored -> null
        }
        if (next != null) move(next)
        return state
    }

    fun addressChangeEffectiveAt(): Long = addressChangeEffectiveAt

    private fun move(next: LeaseState) {
        state = next
        history.add(next)
    }
}
