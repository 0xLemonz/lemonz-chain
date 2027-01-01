package com.lemonz.cloudminer.feature.dashboard

import android.app.Application
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.lemonz.cloudminer.BuildConfig
import com.lemonz.cloudminer.core.AndroidKeystoreManager
import com.lemonz.cloudminer.core.ApiResult
import com.lemonz.cloudminer.core.DualPinningClient
import com.lemonz.cloudminer.core.EncryptedConfigStore
import com.lemonz.cloudminer.core.FlushResult
import com.lemonz.cloudminer.core.JcaEd25519Verifier
import com.lemonz.cloudminer.core.Lease
import com.lemonz.cloudminer.core.LeaseEvent
import com.lemonz.cloudminer.core.LeaseState
import com.lemonz.cloudminer.core.LeaseStateMachine
import com.lemonz.cloudminer.core.LoadLevel
import com.lemonz.cloudminer.core.LoadQuota
import com.lemonz.cloudminer.core.PayoutTicket
import com.lemonz.cloudminer.core.PinCheck
import com.lemonz.cloudminer.core.PoolApiClient
import com.lemonz.cloudminer.core.PoolStatus
import com.lemonz.cloudminer.core.ShieldedAddressValidator
import com.lemonz.cloudminer.core.sanitizeAddressInput
import com.lemonz.cloudminer.core.stripDangerousBidi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.random.Random

data class MinerUiState(
    val leaseState: LeaseState = LeaseState.SIGNED_OUT,
    val status: PoolStatus? = null,
    val activeLease: Lease? = null,
    val payoutAddressInput: String = "",
    val ticket: PayoutTicket? = null,
    val lastFlush: FlushResult? = null,
    val message: String? = null,
    val errorCode: String? = null,
    val errorMessage: String? = null,
    val transportBlockedCode: String? = null,
    val configSequence: Long = 0L,
    val configValidUntil: Long = 0L,
    val deviceId: String = "",
    val securityLabel: String = "…",
    val polling: Boolean = false,
    val busy: Boolean = false,
    // Cloud-LEC v2.0 edge telemetry (`X-LEC-Load / X-LEC-Quota / X-LEC-Failover / ...`).
    val edgeLevel: LoadLevel = LoadLevel.UNKNOWN,
    val edgeQuota: LoadQuota? = null,
    val edgeFailoverUrl: String? = null,
    val edgeFailoverRejected: Boolean = false,
    val edgeNodeId: String? = null,
    val edgeGenesis: String? = null,
    val edgeCache: String? = null,
    val edgePollingStopped: Boolean = false,
)

/** Polling base interval (ms) when the edge reports `ok` or sends no load headers. */
const val POLL_BASE_MS: Long = 10_000L

/**
 * Dashboard / lease / payout controller. Polls the pool only while a screen is resumed
 * (no foreground service, no background work, no FCM). Zero local proof-of-work: the
 * phone only requests cloud worker leases and reads share-derived hashrate.
 */
class MinerViewModel(app: Application) : AndroidViewModel(app) {
    private val keystore = AndroidKeystoreManager(app)
    private val store = EncryptedConfigStore(app)
    private val client = DualPinningClient(
        rootPublicKey = BOOTSTRAP_ROOT_PUBKEY,
        verifier = JcaEd25519Verifier(),
        store = store,
        bootstrapPinsHex = BOOTSTRAP_SPKI_PINS,
        bootstrapGatewayUrl = BuildConfig.POOL_API_DEFAULT_URL,
    )
    private val api = PoolApiClient(client, keystore, ShieldedAddressValidator.LecNetwork.DEVNET)
    private val machine = LeaseStateMachine()

    private val _ui = MutableStateFlow(MinerUiState())
    val ui: StateFlow<MinerUiState> = _ui.asStateFlow()

    private var pollJob: Job? = null
    private var welcomeTried = false
    private val rng = Random(System.nanoTime())

    init {
        _ui.value = _ui.value.copy(
            payoutAddressInput = store.loadPayoutAddress(),
            deviceId = keystore.deviceId(),
            securityLabel = keystore.securityLabel(),
            configSequence = client.configSequence(),
            configValidUntil = client.pinnedConfig()?.validUntil ?: 0L,
        )
    }

    // ---- pin manifest / transport gate ------------------------------------------------

    fun refreshPins() = launchIo {
        val check = api.refreshPins()
        when (check) {
            is PinCheck.Usable -> {
                machine.transition(LeaseEvent.TransportRestored)
                publish(
                    _ui.value.copy(
                        configSequence = client.configSequence(),
                        configValidUntil = client.pinnedConfig()?.validUntil ?: 0L,
                        transportBlockedCode = null,
                        message = "Pin manifest #${client.configSequence()} verified",
                    )
                )
            }
            is PinCheck.Blocked -> {
                machine.transition(LeaseEvent.TransportBlocked)
                publish(
                    _ui.value.copy(
                        transportBlockedCode = check.code,
                        errorCode = check.code,
                        errorMessage = check.reason,
                    )
                )
            }
        }
    }

    /**
     * Authenticate the device: register the Keystore public key + `zu…` payout address,
     * or — when the device is already registered (`E-0803`) — prove possession of the key
     * with a signed status request.
     */
    fun connect(deviceName: String = "android-cloud-miner") = launchIo {
        val s0 = _ui.value
        val address = sanitizeAddressInput(s0.payoutAddressInput)
        machine.transition(LeaseEvent.BeginAuth)
        publish(_ui.value)
        val reg = api.register(deviceName, address)
        when (reg) {
            is ApiResult.Ok -> {
                store.savePayoutAddress(address)
                machine.transition(LeaseEvent.AuthSucceeded)
                publish(_ui.value.copy(message = "Device registered (${keystore.schemeName})", errorCode = null, errorMessage = null))
                refreshStatusBlocking()
            }
            is ApiResult.Err -> if (reg.code == "E-0803") {
                // Already registered: verify key possession with a signed request.
                when (val st = api.status()) {
                    is ApiResult.Ok -> {
                        store.savePayoutAddress(address)
                        machine.transition(LeaseEvent.AuthSucceeded)
                        applyStatus(st.value)
                        publish(_ui.value.copy(message = "Signed in with existing device key", errorCode = null, errorMessage = null))
                    }
                    is ApiResult.Err -> failAuth(st)
                    is ApiResult.Blocked -> blockTransport(st.code, st.message)
                }
            } else {
                failAuth(reg)
            }
            is ApiResult.Blocked -> blockTransport(reg.code, reg.message)
        }
    }

    private fun failAuth(e: ApiResult.Err) {
        machine.transition(LeaseEvent.AuthFailed)
        publish(_ui.value.copy(errorCode = e.code, errorMessage = e.message))
    }

    // ---- status polling ----------------------------------------------------------------

    fun onScreenResumed() {
        if (pollJob?.isActive == true) return
        pollJob = viewModelScope.launch(Dispatchers.IO) {
            while (true) {
                if (!isOnline()) {
                    // Offline: keep the last cached status, show one calm banner, retry slowly.
                    if (_ui.value.message?.startsWith("No internet") != true) {
                        publish(_ui.value.copy(message = "No internet — showing last cached status; retrying…"))
                    }
                    delay(15_000L)
                    continue
                } else if (_ui.value.message?.startsWith("No internet") == true) {
                    publish(_ui.value.copy(message = null))
                }
                if (!welcomeTried) {
                    welcomeTried = true
                    refreshPinsBlocking()
                    if (_ui.value.transportBlockedCode == null && _ui.value.payoutAddressInput.isNotBlank()) {
                        connectBlocking()
                    }
                } else if (machine.state != LeaseState.SIGNED_OUT &&
                    machine.state != LeaseState.BLOCKED_TRANSPORT &&
                    machine.state != LeaseState.BLOCKED_AUTH
                ) {
                    heartbeatBlocking()
                    refreshStatusBlocking()
                }
                publishEdge()
                // Adaptive polling on the Cloud-LEC edge headers:
                //   ok/unknown -> base · warn (>=65%) -> 2x ±20% jitter · limit/shed (>=85%) -> STOP
                val decision = api.edgePollingDecision(POLL_BASE_MS) { rng.nextDouble() }
                if (decision.stop) {
                    publish(_ui.value.copy(polling = false, edgePollingStopped = true))
                    pollJob = null
                    break
                }
                publish(_ui.value.copy(polling = true, edgePollingStopped = false))
                delay(decision.delayMs)
            }
        }
    }

    fun onScreenPaused() {
        pollJob?.cancel()
        pollJob = null
        // AbortController equivalent: no in-flight OHTTP exchange survives backgrounding.
        com.lemonz.cloudminer.core.MobileFfi.abortOhttpRequest()
        publish(_ui.value.copy(polling = false))
    }

    /** True when the active network advertises internet capability (ACCESS_NETWORK_STATE). */
    private fun isOnline(): Boolean {
        return try {
            val cm = getApplication<Application>().getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return true
            val network = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(network) ?: return false
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        } catch (_: Exception) {
            true
        }
    }

    fun refreshNow() = launchIo {
        refreshPinsBlocking()
        heartbeatBlocking()
        refreshStatusBlocking()
        publishEdge()
        publish(_ui.value.copy(edgePollingStopped = false))
        if (pollJob?.isActive != true) {
            onScreenResumed()
        }
    }

    /** Copy the latest `X-LEC-*` edge headers into the UI state. */
    private fun publishEdge() {
        val info = api.lastEdge
        publish(
            _ui.value.copy(
                edgeLevel = info?.level ?: LoadLevel.UNKNOWN,
                edgeQuota = info?.quota,
                edgeFailoverUrl = info?.failoverUrl,
                edgeFailoverRejected = info?.failoverRejected ?: false,
                edgeNodeId = info?.nodeId,
                edgeGenesis = info?.genesis,
                edgeCache = info?.cache,
            )
        )
    }

    private fun refreshPinsBlocking() {
        when (val check = api.refreshPins()) {
            is PinCheck.Usable -> {
                machine.transition(LeaseEvent.TransportRestored)
                publish(
                    _ui.value.copy(
                        configSequence = client.configSequence(),
                        configValidUntil = client.pinnedConfig()?.validUntil ?: 0L,
                        transportBlockedCode = null,
                    )
                )
            }
            is PinCheck.Blocked -> {
                machine.transition(LeaseEvent.TransportBlocked)
                publish(_ui.value.copy(transportBlockedCode = check.code, errorCode = check.code, errorMessage = check.reason))
            }
        }
    }

    private fun connectBlocking() {
        val address = sanitizeAddressInput(_ui.value.payoutAddressInput)
        machine.transition(LeaseEvent.BeginAuth)
        when (val reg = api.register("android-cloud-miner", address)) {
            is ApiResult.Ok -> {
                store.savePayoutAddress(address)
                machine.transition(LeaseEvent.AuthSucceeded)
            }
            is ApiResult.Err -> if (reg.code == "E-0803") {
                when (val st = api.status()) {
                    is ApiResult.Ok -> {
                        store.savePayoutAddress(address)
                        machine.transition(LeaseEvent.AuthSucceeded)
                        applyStatus(st.value)
                    }
                    is ApiResult.Err -> failAuth(st)
                    is ApiResult.Blocked -> blockTransport(st.code, st.message)
                }
            } else {
                failAuth(reg)
            }
            is ApiResult.Blocked -> blockTransport(reg.code, reg.message)
        }
    }

    private fun refreshStatusBlocking() {
        when (val r = api.status()) {
            is ApiResult.Ok -> applyStatus(r.value)
            is ApiResult.Err -> publish(_ui.value.copy(errorCode = r.code, errorMessage = r.message))
            is ApiResult.Blocked -> blockTransport(r.code, r.message)
        }
    }

    private fun applyStatus(status: PoolStatus) {
        val dev = status.device
        val live = dev?.leases?.firstOrNull { it.isLive } ?: dev?.leases?.firstOrNull()
        // Drive the state machine from observed server state (idempotent, tolerant of restarts).
        when {
            live != null && live.status == "DEGRADED" && machine.state == LeaseState.LEASE_ACTIVE ->
                machine.transition(LeaseEvent.HeartbeatDegraded)
            live != null && live.status == "ACTIVE" && machine.state == LeaseState.LEASE_DEGRADED ->
                machine.transition(LeaseEvent.HeartbeatOk)
            live != null && live.isLive && machine.state == LeaseState.LEASE_REQUESTED ->
                machine.transition(LeaseEvent.LeaseGranted)
            live != null && live.isLive && (machine.state == LeaseState.READY || machine.state == LeaseState.LEASE_STOPPED) ->
                machine.transition(LeaseEvent.RequestLease).also { machine.transition(LeaseEvent.LeaseGranted) }
            live == null && machine.state == LeaseState.LEASE_STOPPING ->
                machine.transition(LeaseEvent.LeaseStopped)
        }
        // Sync payout state with the latest payout record.
        val latest = status.payouts.maxByOrNull { it.payoutId }
        if (latest != null) {
            if (machine.state == LeaseState.PAYOUT_QUEUED && latest.state != "QUEUED") {
                machine.transition(LeaseEvent.PayoutBroadcast)
            }
            if (machine.state == LeaseState.PAYOUT_BROADCAST && latest.isFinalized) {
                machine.transition(LeaseEvent.PayoutFinalized)
            }
        }
        val pendingChange = dev?.pendingAddressChange
        if (pendingChange != null && machine.state != LeaseState.ADDRESS_CHANGE_PENDING &&
            (machine.state == LeaseState.READY || machine.state == LeaseState.LEASE_ACTIVE || machine.state == LeaseState.LEASE_DEGRADED)
        ) {
            machine.transition(LeaseEvent.AddressChangeRequested(System.currentTimeMillis() / 1000L, pendingChange.effectiveAt))
        }
        if (pendingChange == null && machine.state == LeaseState.ADDRESS_CHANGE_PENDING) {
            machine.transition(LeaseEvent.AddressChangeConfirmed(Long.MAX_VALUE))
        }
        publish(
            _ui.value.copy(
                status = status,
                activeLease = live,
                transportBlockedCode = null,
            )
        )
    }

    private fun heartbeatBlocking() {
        val lease = _ui.value.activeLease ?: return
        if (!lease.isLive) return
        when (val r = api.heartbeat(lease.leaseId)) {
            is ApiResult.Ok -> {
                if (machine.state == LeaseState.LEASE_DEGRADED) machine.transition(LeaseEvent.HeartbeatOk)
                publish(_ui.value.copy(activeLease = r.value))
            }
            is ApiResult.Err -> {
                if (machine.state == LeaseState.LEASE_ACTIVE) machine.transition(LeaseEvent.HeartbeatDegraded)
                publish(_ui.value.copy(errorCode = r.code, errorMessage = r.message))
            }
            is ApiResult.Blocked -> {
                if (machine.state == LeaseState.LEASE_ACTIVE) machine.transition(LeaseEvent.HeartbeatDegraded)
                blockTransport(r.code, r.message)
            }
        }
    }

    private fun blockTransport(code: String, message: String) {
        machine.transition(LeaseEvent.TransportBlocked)
        publish(_ui.value.copy(transportBlockedCode = code, errorCode = code, errorMessage = message))
    }

    // ---- user actions ------------------------------------------------------------------

    fun onAddressChanged(v: String) {
        // Strip dangerous bidi / invisible chars from a pasted address before it is shown
        // or validated; the validator still rejects any non-ASCII input fail-closed (E-0804).
        publish(_ui.value.copy(payoutAddressInput = stripDangerousBidi(v)))
    }

    /**
     * Local pre-flight check only (no network): returns null if valid shielded `zu…`
     * address, otherwise a displayable error message (e.g. `E-0401` for `tu…`).
     */
    fun validateAddress(input: String): String? {
        return when (val v = ShieldedAddressValidator.validate(sanitizeAddressInput(input), ShieldedAddressValidator.LecNetwork.DEVNET)) {
            is ShieldedAddressValidator.Result.Valid -> null
            is ShieldedAddressValidator.Result.Invalid -> "${v.code}: ${v.message}"
        }
    }

    fun startLease(workerPoolId: String, requestedHps: Long, durationEpochs: Long, ackPoolFeeBps: Int) = launchIo {
        val address = sanitizeAddressInput(_ui.value.payoutAddressInput)
        val err = validateAddress(address)
        if (err != null) {
            publish(_ui.value.copy(errorCode = err.substringBefore(':'), errorMessage = err))
            return@launchIo
        }
        machine.transition(LeaseEvent.RequestLease)
        publish(_ui.value.copy(busy = true, errorCode = null, errorMessage = null))
        when (val r = api.requestLease(workerPoolId, requestedHps, durationEpochs, address, ackPoolFeeBps)) {
            is ApiResult.Ok -> {
                machine.transition(LeaseEvent.LeaseGranted)
                publish(_ui.value.copy(activeLease = r.value, busy = false, message = "Lease ${r.value.leaseId.take(12)}… active"))
                refreshStatusBlocking()
            }
            is ApiResult.Err -> {
                machine.transition(LeaseEvent.LeaseRejected)
                publish(_ui.value.copy(busy = false, errorCode = r.code, errorMessage = r.message))
            }
            is ApiResult.Blocked -> {
                machine.transition(LeaseEvent.LeaseRejected)
                blockTransport(r.code, r.message)
                publish(_ui.value.copy(busy = false))
            }
        }
    }

    fun stopLease() = launchIo {
        val lease = _ui.value.activeLease ?: return@launchIo
        machine.transition(LeaseEvent.StopRequested)
        publish(_ui.value.copy(busy = true))
        when (val r = api.stopLease(lease.leaseId)) {
            is ApiResult.Ok -> {
                machine.transition(LeaseEvent.LeaseStopped)
                publish(_ui.value.copy(busy = false, message = "Lease stopped"))
                refreshStatusBlocking()
            }
            is ApiResult.Err -> publish(_ui.value.copy(busy = false, errorCode = r.code, errorMessage = r.message))
            is ApiResult.Blocked -> blockTransport(r.code, r.message)
        }
    }

    fun requestPayout(amountLem: Long? = null) = launchIo {
        machine.transition(LeaseEvent.PayoutRequested)
        publish(_ui.value.copy(busy = true, errorCode = null, errorMessage = null))
        when (val r = api.requestPayout(amountLem)) {
            is ApiResult.Ok -> publish(_ui.value.copy(busy = false, ticket = r.value, message = "Shielded payout queued: ${r.value.ticketId.take(12)}…"))
            is ApiResult.Err -> publish(_ui.value.copy(busy = false, errorCode = r.code, errorMessage = r.message))
            is ApiResult.Blocked -> blockTransport(r.code, r.message).also { publish(_ui.value.copy(busy = false)) }
        }
        refreshStatusBlocking()
    }

    fun flushPayouts() = launchIo {
        publish(_ui.value.copy(busy = true, errorCode = null, errorMessage = null))
        when (val r = api.flushPayouts()) {
            is ApiResult.Ok -> if (r.value != null) {
                machine.transition(LeaseEvent.PayoutBroadcast)
                publish(_ui.value.copy(busy = false, lastFlush = r.value, message = "Payout broadcast (${r.value.actionCount} actions)"))
            } else {
                publish(_ui.value.copy(busy = false, message = "No queued payouts to flush"))
            }
            is ApiResult.Err -> {
                // A flush error may have happened after the node accepted the tx:
                // never auto-retry; show PAYOUT_UNKNOWN and let the user re-sync.
                if (machine.state == LeaseState.PAYOUT_QUEUED) {
                    machine.transition(LeaseEvent.PayoutFailedUnknown)
                }
                publish(_ui.value.copy(busy = false, errorCode = r.code, errorMessage = r.message))
            }
            is ApiResult.Blocked -> blockTransport(r.code, r.message).also { publish(_ui.value.copy(busy = false)) }
        }
        refreshStatusBlocking()
    }

    fun changePayoutAddress(newAddress: String) = launchIo {
        // Strip bidi/invisible chars + trim BEFORE validation and BEFORE the request, so
        // a pasted address with hidden RTL marks is sent identically to what was validated.
        val cleanAddress = sanitizeAddressInput(newAddress)
        val err = validateAddress(cleanAddress)
        if (err != null) {
            publish(_ui.value.copy(errorCode = err.substringBefore(':'), errorMessage = err))
            return@launchIo
        }
        publish(_ui.value.copy(busy = true, errorCode = null, errorMessage = null))
        when (val r = api.changePayoutAddress(cleanAddress)) {
            is ApiResult.Ok -> {
                machine.transition(
                    LeaseEvent.AddressChangeRequested(
                        System.currentTimeMillis() / 1000L,
                        r.value,
                    )
                )
                publish(_ui.value.copy(busy = false, message = "Address change pending — effective after 24 h cooldown"))
                refreshStatusBlocking()
            }
            is ApiResult.Err -> publish(_ui.value.copy(busy = false, errorCode = r.code, errorMessage = r.message))
            is ApiResult.Blocked -> blockTransport(r.code, r.message).also { publish(_ui.value.copy(busy = false)) }
        }
    }

    fun cancelAddressChange() = launchIo {
        when (val r = api.cancelPayoutAddressChange()) {
            is ApiResult.Ok -> {
                publish(_ui.value.copy(message = "Address change cancelled"))
                refreshStatusBlocking()
            }
            is ApiResult.Err -> publish(_ui.value.copy(errorCode = r.code, errorMessage = r.message))
            is ApiResult.Blocked -> blockTransport(r.code, r.message)
        }
    }

    fun clearMessage() {
        publish(_ui.value.copy(message = null, errorCode = null, errorMessage = null))
    }

    // ---- read-only accessors for the Security tab --------------------------------------

    fun pinCheck(): PinCheck = client.check()

    fun pinCooldown(): Pair<Boolean, Long> =
        client.rotationGate().isInCooldown(System.currentTimeMillis() / 1000L) to
            client.rotationGate().effectiveAt()

    fun ohttpAvailable(): Boolean = com.lemonz.cloudminer.core.MobileFfi.isAvailable()

    // ---- plumbing ----------------------------------------------------------------------

    private fun publish(next: MinerUiState) {
        _ui.value = next.copy(leaseState = machine.state)
    }

    private fun launchIo(block: suspend () -> Unit) {
        viewModelScope.launch(Dispatchers.IO) {
            block()
            publishEdge()
            withContext(Dispatchers.Main) { publish(_ui.value) }
        }
    }

    override fun onCleared() {
        pollJob?.cancel()
        super.onCleared()
    }

    companion object {
        /** Bootstrap root Ed25519 public key (32 bytes) provisioned per network at release. */
        val BOOTSTRAP_ROOT_PUBKEY: ByteArray = ByteArray(32) { 0x4C }

        /**
         * Bootstrap SPKI SHA-256 pins for the first `GET /v1/pool/pins` fetch (hex, 64 chars
         * each), provisioned per release via BuildConfig and mirrored in
         * `network_security_config.xml`. Empty ⇒ fail-closed `E-0510` until provisioned.
         */
        val BOOTSTRAP_SPKI_PINS: Set<String> = BuildConfig.BOOTSTRAP_SPKI_PINS
            .split(',')
            .map { it.trim().lowercase() }
            .filter { it.length == 64 && it.all { c -> (c in '0'..'9') || (c in 'a'..'f') } }
            .toSet()
    }
}
