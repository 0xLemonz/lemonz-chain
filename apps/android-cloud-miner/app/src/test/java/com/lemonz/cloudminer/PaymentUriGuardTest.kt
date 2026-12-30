package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.PaymentUriGuard
import com.lemonz.cloudminer.core.PaymentUriResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PaymentUriGuardTest {
    @Test
    fun acceptsSingleShieldedPaymentWithAmountAndMemo() {
        val r = PaymentUriGuard.parse("lemonz:zud1qexample?amount=1.5&memo=hello%20world")
        assertTrue(r is PaymentUriResult.Accepted)
        r as PaymentUriResult.Accepted
        assertEquals("lemonz", r.scheme)
        assertEquals("zud1qexample", r.address)
        assertEquals(150_000_000L, r.amountLem)
        assertEquals("hello world", r.memo)
    }

    @Test
    fun rejectsMultiPaymentUriFailClosed() {
        // ZIP-321 multi-recipient: first address in path + another `address=` query param.
        val r = PaymentUriGuard.parse("lemonz:zud1qfirst?amount=1&address=zud1qsecond&amount=2")
        assertTrue(r is PaymentUriResult.Rejected)
        assertEquals("E-0404", (r as PaymentUriResult.Rejected).code)
        assertTrue(r.reason.contains("multi-payment"))
        // Two query-only addresses also rejected.
        val r2 = PaymentUriGuard.parse("lemonz:?address=zud1qa&address=zud1qb")
        assertTrue(r2 is PaymentUriResult.Rejected && r2.code == "E-0404")
    }

    @Test
    fun stripsDangerousBidiAndPreservesZwnjInMemo() {
        val r = PaymentUriGuard.parse("lemonz:zud1qexample?memo=hi%E2%80%AE%E2%80%8B%20%D9%85%DB%8C%E2%80%8C%D8%B1%D9%88%D8%AF")
        assertTrue(r is PaymentUriResult.Accepted)
        val a = r as PaymentUriResult.Accepted
        // RLO + ZWSP stripped from memo; Persian ZWNJ U+200C preserved.
        assertEquals("hi می\u200Cرود", a.memo)
        assertTrue(!a.sanitizedUri.contains('\u202E'))
    }

    @Test
    fun rejectsTransparentAndUnsafeSchemesAndBadAmounts() {
        val tu = PaymentUriGuard.parse("lemonz:tud1qexample?amount=1")
        assertTrue(tu is PaymentUriResult.Rejected && tu.code == "E-0401")
        for (bad in listOf("https://evil.example", "file:///etc/passwd", "javascript:alert(1)", "", "lemonz:")) {
            val r = PaymentUriGuard.parse(bad)
            assertTrue("expected rejection for '$bad'", r is PaymentUriResult.Rejected)
        }
        val badAmt = PaymentUriGuard.parse("lemonz:zud1qexample?amount=1.123456789")
        assertTrue(badAmt is PaymentUriResult.Rejected && badAmt.code == "E-0404")
        assertTrue(PaymentUriGuard.parse(null) is PaymentUriResult.Rejected)
    }

    @Test
    fun rejectsAmountOverflowInsteadOfWrappingToSmallOrNegativeLem() {
        // Phase 6: `whole * 1e8` wrapped past Long.MAX_VALUE. A huge "amount" must be
        // rejected, never wrapped into a small/negative lem value.
        assertEquals(null, PaymentUriGuard.parseLem("92233720369"))
        assertEquals(null, PaymentUriGuard.parseLem("184467440738"))
        assertEquals(null, PaymentUriGuard.parseLem("999999999999999"))
        assertEquals(null, PaymentUriGuard.parseLem("0"))
        assertEquals(null, PaymentUriGuard.parseLem("0.00000000"))
        // Exact boundary: Long.MAX_VALUE lem = 92,233,720,368.54775807 LEC.
        assertEquals(Long.MAX_VALUE, PaymentUriGuard.parseLem("92233720368.54775807"))
        assertEquals(null, PaymentUriGuard.parseLem("92233720368.54775808"))
        assertEquals(150_000_000L, PaymentUriGuard.parseLem("1.5"))
        assertEquals(1L, PaymentUriGuard.parseLem("0.00000001"))
        val overflowUri = PaymentUriGuard.parse("lemonz:zud1qexample?amount=184467440738")
        assertTrue(overflowUri is PaymentUriResult.Rejected && overflowUri.code == "E-0404")
        val zeroUri = PaymentUriGuard.parse("lemonz:zud1qexample?amount=0")
        assertTrue(zeroUri is PaymentUriResult.Rejected && zeroUri.code == "E-0404")
        val boundaryUri = PaymentUriGuard.parse("lemonz:zud1qexample?amount=92233720368.54775807")
        assertTrue(boundaryUri is PaymentUriResult.Accepted)
        assertEquals(Long.MAX_VALUE, (boundaryUri as PaymentUriResult.Accepted).amountLem)
    }
}
