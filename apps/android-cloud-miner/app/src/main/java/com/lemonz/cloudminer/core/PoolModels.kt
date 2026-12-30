package com.lemonz.cloudminer.core

/** Lemonz Cloud Miner API models — parse from the JSON returned by `lec-pool` routes. */

const val LEM_PER_LEC: Long = 100_000_000L

const val LEASE_STATUS_ACTIVE = "ACTIVE"
const val LEASE_STATUS_DEGRADED = "DEGRADED"
const val LEASE_STATUS_STOPPED = "STOPPED"
const val LEASE_STATUS_EXPIRED = "EXPIRED"

const val PAYOUT_STATE_QUEUED = "QUEUED"
const val PAYOUT_STATE_BROADCAST = "BROADCAST"
const val PAYOUT_STATE_POW_UNFINALIZED = "POW_UNFINALIZED"
const val PAYOUT_STATE_FINALIZED_QC = "FINALIZED_QC"
const val PAYOUT_STATE_UNKNOWN = "PAYOUT_UNKNOWN"

data class Lease(
    val leaseId: String,
    val status: String,
    val workerPoolId: String,
    val requestedHps: Long,
    val nominalHps: Long,
    val allocatedWorkers: List<String>,
    val effectiveHps5m: Long,
    val acceptedShares: Long,
    val rejectedShares: Long,
    val estLecLem: Long,
    val accruedLem: Long,
    val poolFeeBps: Int,
    val durationEpochs: Long,
    val startedAt: Long,
    val expiresAt: Long,
    val payoutAddress: String,
) {
    val isLive: Boolean get() = status == LEASE_STATUS_ACTIVE || status == LEASE_STATUS_DEGRADED

    companion object {
        fun parse(v: JsonVal): Lease = Lease(
            leaseId = v.str("lease_id"),
            status = v.str("status"),
            workerPoolId = v.str("worker_pool_id"),
            requestedHps = v.long("requested_hps"),
            nominalHps = v.long("nominal_hps"),
            allocatedWorkers = v.stringList("allocated_workers"),
            effectiveHps5m = v.long("effective_hps_5m"),
            acceptedShares = v.long("accepted_shares"),
            rejectedShares = v.long("rejected_shares"),
            estLecLem = v.long("est_lec_lem"),
            accruedLem = v.long("accrued_lem"),
            poolFeeBps = v.long("pool_fee_bps").toInt(),
            durationEpochs = v.long("duration_epochs"),
            startedAt = v.long("started_at"),
            expiresAt = v.long("expires_at"),
            payoutAddress = v.str("payout_address"),
        )
    }
}

data class PayoutLine(
    val zuAddress: String,
    val amountLem: Long,
    val receiptSignature: String,
) {
    companion object {
        fun parse(v: JsonVal): PayoutLine = PayoutLine(
            zuAddress = v.str("zu_address"),
            amountLem = v.long("amount_lem"),
            receiptSignature = v.str("receipt_signature"),
        )
    }
}

data class PayoutRecord(
    val payoutId: String,
    val txid: String,
    val totalLem: Long,
    val feeLem: Long,
    val actionCount: Int,
    val state: String,
    val confirmations: Long,
    val finalizedHeight: Long?,
    val lines: List<PayoutLine>,
) {
    val isFinalized: Boolean get() = state == PAYOUT_STATE_FINALIZED_QC
    val isUnfinalized: Boolean
        get() = state == PAYOUT_STATE_BROADCAST ||
            state == PAYOUT_STATE_POW_UNFINALIZED ||
            state == PAYOUT_STATE_QUEUED

    companion object {
        fun parse(v: JsonVal): PayoutRecord = PayoutRecord(
            payoutId = v.str("payout_id"),
            txid = v.str("txid"),
            totalLem = v.long("total_lem"),
            feeLem = v.long("fee_lem"),
            actionCount = v.long("action_count").toInt(),
            state = v.str("state"),
            confirmations = v.long("confirmations"),
            finalizedHeight = v.longOrNull("finalized_height"),
            lines = v.arrayOrEmpty("lines").map { PayoutLine.parse(it) },
        )
    }
}

data class PendingAddressChange(
    val newAddress: String,
    val effectiveAt: Long,
) {
    companion object {
        fun parseOrNull(v: JsonVal?): PendingAddressChange? {
            if (v == null || v is JsonVal.Null) return null
            return PendingAddressChange(
                newAddress = v.str("new_address"),
                effectiveAt = v.long("effective_at"),
            )
        }
    }
}

data class DeviceView(
    val deviceId: String,
    val deviceStatus: String,
    val payoutAddress: String,
    val pendingAddressChange: PendingAddressChange?,
    val accruedLem: Long,
    val paidLem: Long,
    val acceptedSharesTotal: Long,
    val rejectedSharesTotal: Long,
    val leases: List<Lease>,
) {
    val suspended: Boolean get() = deviceStatus == "SUSPENDED"

    companion object {
        fun parse(v: JsonVal): DeviceView = DeviceView(
            deviceId = v.str("device_id"),
            deviceStatus = v.str("device_status"),
            payoutAddress = v.str("payout_address"),
            pendingAddressChange = PendingAddressChange.parseOrNull(v.fieldOrNull("pending_payout_address")),
            accruedLem = v.long("accrued_lem"),
            paidLem = v.long("paid_lem"),
            acceptedSharesTotal = v.long("accepted_shares_total"),
            rejectedSharesTotal = v.long("rejected_shares_total"),
            leases = v.arrayOrEmpty("leases").map { Lease.parse(it) },
        )
    }
}

data class PoolStatus(
    val network: String,
    val height: Long,
    val epoch: Long,
    val poolFeeBps: Int,
    val minPayoutLem: Long,
    val poolHps: Long,
    val activeLeases: Long,
    val workersTotal: Long,
    val workersBusy: Long,
    val acceptedSharesTotal: Long,
    val rejectedSharesTotal: Long,
    val blocksFound: Long,
    val shareVerifyAvgMicros: Long,
    val device: DeviceView?,
    val payouts: List<PayoutRecord>,
    val accruedLem: Long,
    val paidLem: Long,
    val pendingPayoutLem: Long,
    val finalizedLem: Long,
    val unfinalizedLem: Long,
    val now: Long,
    /** Optional chain identity pins echoed by the pool status (`genesis_hash`, `pvk_sha256`). */
    val genesisHash: String? = null,
    val pvkSha256: String? = null,
) {
    /** Finalized (BFT · FINALIZED_QC) balance, in lem. */
    val finalizedBalanceLem: Long get() = finalizedLem

    /** Unfinalized (PoW · POW_UNFINALIZED) balance, in lem — NOT spendable yet. */
    val unfinalizedBalanceLem: Long get() = unfinalizedLem

    companion object {
        fun parse(v: JsonVal): PoolStatus {
            val dev = v.fieldOrNull("device")
            return PoolStatus(
                network = v.str("network"),
                height = v.long("height"),
                epoch = v.long("epoch"),
                poolFeeBps = v.long("pool_fee_bps").toInt(),
                minPayoutLem = v.long("min_payout_lem"),
                poolHps = v.long("pool_hps"),
                activeLeases = v.long("active_leases"),
                workersTotal = v.long("workers_total"),
                workersBusy = v.long("workers_busy"),
                acceptedSharesTotal = v.long("accepted_shares_total"),
                rejectedSharesTotal = v.long("rejected_shares_total"),
                blocksFound = v.long("blocks_found"),
                shareVerifyAvgMicros = v.long("share_verify_avg_micros"),
                device = if (dev == null || dev is JsonVal.Null) null else DeviceView.parse(dev),
                payouts = v.arrayOrEmpty("payouts").map { PayoutRecord.parse(it) },
                accruedLem = v.long("accrued_lem"),
                paidLem = v.long("paid_lem"),
                pendingPayoutLem = v.long("pending_payout_lem"),
                finalizedLem = v.long("finalized_lem"),
                unfinalizedLem = v.long("unfinalized_lem"),
                now = v.long("now"),
                genesisHash = v.strOrNull("genesis_hash"),
                pvkSha256 = v.strOrNull("pvk_sha256"),
            )
        }
    }
}

data class PayoutTicket(
    val ticketId: String,
    val amountLem: Long,
    val payoutAddress: String,
    val requestedAt: Long,
) {
    companion object {
        fun parse(v: JsonVal): PayoutTicket = PayoutTicket(
            ticketId = v.str("ticket_id"),
            amountLem = v.long("amount_lem"),
            payoutAddress = v.str("payout_address"),
            requestedAt = v.longOrNull("requested_at") ?: 0L,
        )
    }
}

data class FlushResult(
    val payoutId: String,
    val txid: String,
    val totalLem: Long,
    val feeLem: Long,
    val actionCount: Int,
    val receipts: List<FlushReceipt>,
) {
    companion object {
        fun parse(v: JsonVal): FlushResult = FlushResult(
            payoutId = v.str("payout_id"),
            txid = v.str("txid"),
            totalLem = v.long("total_lem"),
            feeLem = v.long("fee_lem"),
            actionCount = v.long("action_count").toInt(),
            receipts = v.arrayOrEmpty("receipts").map { r ->
                FlushReceipt(
                    payoutId = r.str("payout_id"),
                    txid = r.str("txid"),
                    payoutAddress = r.str("payout_address"),
                    amountLem = r.long("amount_lem"),
                    totalLem = r.long("total_lem"),
                    feeLem = r.long("fee_lem"),
                    actionCount = r.long("action_count").toInt(),
                    poolSignature = r.str("pool_signature"),
                )
            },
        )
    }
}

data class FlushReceipt(
    val payoutId: String,
    val txid: String,
    val payoutAddress: String,
    val amountLem: Long,
    val totalLem: Long,
    val feeLem: Long,
    val actionCount: Int,
    val poolSignature: String,
)

object LecFormat {
    /** 3.43000000 → "3.43 LEC" (up to 8 decimals, trailing zeros trimmed). */
    fun lec(lem: Long): String {
        val neg = lem < 0
        val abs = if (neg) -lem else lem
        val whole = abs / LEM_PER_LEC
        val frac = abs % LEM_PER_LEC
        if (frac == 0L) return (if (neg) "-" else "") + "$whole LEC"
        val fracStr = frac.toString().padStart(8, '0').trimEnd('0')
        return (if (neg) "-" else "") + "$whole.$fracStr LEC"
    }

    /** Human hashrate: 800000000000 → "800 GH/s". */
    fun hps(h: Long): String {
        val units = listOf("H/s", "kH/s", "MH/s", "GH/s", "TH/s", "PH/s")
        var v = h.toDouble()
        var u = 0
        while (v >= 1000.0 && u < units.size - 1) {
            v /= 1000.0
            u++
        }
        return if (u == 0) "${h} ${units[0]}" else String.format(java.util.Locale.US, "%.1f %s", v, units[u])
    }
}
