package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.FlushResult
import com.lemonz.cloudminer.core.JsonVal
import com.lemonz.cloudminer.core.LecFormat
import com.lemonz.cloudminer.core.PayoutTicket
import com.lemonz.cloudminer.core.PoolStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PoolModelsTest {
    private val statusJson = """
        {"network":"devnet","height":12,"epoch":0,"pool_fee_bps":200,"min_payout_lem":5000000,
         "pool_hps":800000000000,"active_leases":1,"workers_total":8,"workers_busy":1,
         "accepted_shares_total":3,"rejected_shares_total":0,"blocks_found":1,
         "share_verify_avg_micros":142,
         "device":{"device_id":"abc123","device_status":"ACTIVE",
           "payout_address":"zud1qexample","pending_payout_address":{"new_address":"zud1qnew","effective_at":1800086400},
           "accrued_lem":0,"paid_lem":343000000,"accepted_shares_total":3,"rejected_shares_total":0,
           "leases":[{"lease_id":"lease-1","status":"ACTIVE","worker_pool_id":"pool-eu-1",
             "requested_hps":100000000000,"nominal_hps":100000000000,"allocated_workers":["w-1"],
             "effective_hps_5m":42000000000,"accepted_shares":3,"rejected_shares":0,"est_lec_lem":100,
             "accrued_lem":0,"pool_fee_bps":200,"duration_epochs":2,"started_at":1800000000,
             "expires_at":1800003600,"payout_address":"zud1qexample"}]},
         "payouts":[{"payout_id":"aa11","txid":"bb22","total_lem":343000000,"fee_lem":800000,
           "action_count":2,"state":"POW_UNFINALIZED","confirmations":1,"finalized_height":null,
           "lines":[{"zu_address":"zud1qexample","amount_lem":343000000,"receipt_signature":"cc33"}]}],
         "accrued_lem":0,"paid_lem":343000000,"pending_payout_lem":0,
         "finalized_lem":0,"unfinalized_lem":343000000,"now":1800000100}
    """.trimIndent()

    @Test
    fun parsesStatusAndFinalitySplit() {
        val s = PoolStatus.parse(JsonVal.parse(statusJson))
        assertEquals("devnet", s.network)
        assertEquals(12L, s.height)
        assertEquals(200, s.poolFeeBps)
        assertEquals(5_000_000L, s.minPayoutLem)
        assertEquals(0L, s.finalizedBalanceLem)
        assertEquals(343_000_000L, s.unfinalizedBalanceLem)
        val dev = s.device
        assertNotNull(dev)
        dev!!
        assertFalse(dev.suspended)
        assertEquals("zud1qnew", dev.pendingAddressChange?.newAddress)
        assertEquals(1_800_086_400L, dev.pendingAddressChange?.effectiveAt)
        assertEquals(1, dev.leases.size)
        val lease = dev.leases[0]
        assertTrue(lease.isLive)
        assertEquals(42_000_000_000L, lease.effectiveHps5m)
        assertEquals(1, lease.allocatedWorkers.size)
        assertEquals(1, s.payouts.size)
        val p = s.payouts[0]
        assertEquals("POW_UNFINALIZED", p.state)
        assertTrue(p.isUnfinalized)
        assertFalse(p.isFinalized)
        assertEquals(null, p.finalizedHeight)
        assertEquals("cc33", p.lines[0].receiptSignature)
    }

    @Test
    fun parsesPayoutTicketAndFlush() {
        val ticket = PayoutTicket.parse(
            JsonVal.parse("""{"ticket_id":"t-1","payout_address":"zud1qexample","amount_lem":343000000,"requested_at":1800000200,"state":"QUEUED"}"""),
        )
        assertEquals("t-1", ticket.ticketId)
        assertEquals(343_000_000L, ticket.amountLem)
        val flush = FlushResult.parse(
            JsonVal.parse(
                """{"payout_id":"p-1","txid":"aa","total_lem":343000000,"fee_lem":800000,"action_count":2,
                   "receipts":[{"payout_id":"p-1","txid":"aa","payout_address":"zud1qexample",
                     "amount_lem":343000000,"total_lem":343000000,"fee_lem":800000,"action_count":2,
                     "pool_signature":"ff00"}]}""",
            ),
        )
        assertEquals(2, flush.actionCount)
        assertEquals(1, flush.receipts.size)
        assertEquals("ff00", flush.receipts[0].poolSignature)
    }

    @Test
    fun lecAndHashrateFormatting() {
        assertEquals("3.43 LEC", LecFormat.lec(343_000_000L))
        assertEquals("0.05 LEC", LecFormat.lec(5_000_000L))
        assertEquals("0 LEC", LecFormat.lec(0L))
        assertEquals("100 LEC", LecFormat.lec(10_000_000_000L))
        assertEquals("800.0 GH/s", LecFormat.hps(800_000_000_000L))
        assertEquals("100.0 MH/s", LecFormat.hps(100_000_000L))
        assertEquals("512 H/s", LecFormat.hps(512L))
    }
}
