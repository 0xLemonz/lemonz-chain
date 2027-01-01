package com.lemonz.cloudminer.core

/**
 * Sanitize + validation rules for the shielded **mining payout address** entered in the
 * One-Tap deploy flow (fixes the Phase 18 `E-0401: a shielded … payout address is
 * required for the miner` dead-end where the wizard had no field for it).
 *
 * The live wallet PWA (`lemonz-wallet-3kz.pages.dev`) defaults to **Live Testnet**
 * (address network byte `0x54`) and emits the MASP v2/v3 shielded format:
 *  * static `zu21…`  — `0x02 || network(1) || 0x01 || owner_pk[32]`
 *  * one-time `zuot1…` — `0x02 || network(1) || 0x02 || d[11] || pk_d[32]`
 *
 * [ShieldedAddressValidator] accepts both the live codec and the legacy unified
 * `zud1…` v1 codec. This object centralizes the default network (TESTNET, matching the
 * live wallet default) and the safe input sanitization shared by the ViewModel, the
 * screens and the JVM tests.
 */
object PayoutAddressRules {
    /** Network byte used for the one-tap deploy payout address (live wallet default). */
    val DEFAULT_NETWORK: ShieldedAddressValidator.LecNetwork =
        ShieldedAddressValidator.LecNetwork.TESTNET

    const val LABEL_FA: String = "آدرس کیف‌پول خصوصی برای دریافت پاداش ماینینگ"
    const val LABEL_EN: String = "Shielded payout address (zu21… / zuot1…)"

    /**
     * Strips dangerous bidi/zero-width controls (preserving Persian ZWNJ elsewhere),
     * removes every whitespace/newline pasted around an address and bounds the length.
     */
    fun sanitize(input: String): String =
        sanitizeAddressInput(input)
            .filterNot { it.isWhitespace() }
            .take(ShieldedAddressValidator.MAX_ADDRESS_CHARS)

    /** Validates a (sanitized) payout address against [network] (default: TESTNET 0x54). */
    fun validate(
        input: String,
        network: ShieldedAddressValidator.LecNetwork = DEFAULT_NETWORK,
    ): ShieldedAddressValidator.Result =
        ShieldedAddressValidator.validate(sanitize(input), network)

    fun isValid(
        input: String,
        network: ShieldedAddressValidator.LecNetwork = DEFAULT_NETWORK,
    ): Boolean = validate(input, network) is ShieldedAddressValidator.Result.Valid

    /** Short bilingual description of why an address was rejected (for inline UI hints). */
    fun errorText(result: ShieldedAddressValidator.Result.Invalid): String =
        "${result.code}: ${result.message}"

    /** Mask for dashboard display (never show the full payout address at a glance). */
    fun mask(address: String): String {
        val a = sanitize(address)
        if (a.isEmpty()) return "—"
        if (a.length <= 20) return a.take(6) + "…" + a.takeLast(4)
        return a.take(10) + "…" + a.takeLast(6)
    }
}
