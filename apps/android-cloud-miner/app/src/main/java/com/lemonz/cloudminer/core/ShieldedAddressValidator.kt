package com.lemonz.cloudminer.core

/**
 * Strict `zu…` (shielded) bech32m validator. Accepts BOTH shielded address codecs used
 * by Lemonz Chain:
 *
 * 1. **Live MASP v2/v3 wallet codec** (`apps/web/packages/core/src/stealth-address.ts`):
 *    * static `zu21…` — payload `0x02 || network(1) || 0x01 || owner_pk[32]` (35 B);
 *      HRP `zu2` (the `1` after `zu2` is the bech32m separator, so addresses read `zu21…`);
 *    * one-time `zuot1…` — payload `0x02 || network(1) || 0x02 || d[11] || pk_d[32]` (46 B);
 *      HRP `zuot`. `owner_pk` / `pk_d` must be a canonical non-zero BN254 Fr and `d` non-zero.
 *    This is what the live wallet PWA (`lemonz-wallet-3kz.pages.dev`, default testnet
 *    network id `0x54`) generates and what users paste from Receive.
 *
 * 2. **Legacy unified v1 codec** — a byte-for-byte port of the Rust `lec-primitives`
 *    codec (Blueprint §3.3): HRP `zu/zut/zud/zur` (network must match), payload
 *    `version(1) || network_id(1) || TLV receivers` where receivers appear in strictly
 *    ascending type order: 1 OrchardShieldedV1 (43 B), 2 PqHybridKem1024 (1602 B),
 *    3 PqRecoveryKeyV1 (32 B), 4 Transparent (20 B, optional, last).
 *
 * Rules shared by both:
 * * lowercase ASCII only, length 1..4096, no whitespace;
 * * **any `tu/tut/tud/tur` transparent address is rejected with `E-0401`** (Shielded Payout Only);
 * * bech32m checksum (const `0x2bc830a3`), strict 5→8 bit conversion without padding.
 */
object ShieldedAddressValidator {

    const val MAX_ADDRESS_CHARS = 4096
    private const val CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    private const val BECH32M_CONST = 0x2bc830a3

    const val DIVERSIFIER_BYTES = 11
    const val FIELD_BYTES = 32
    const val X25519_PK_BYTES = 32
    const val MLKEM_EK_BYTES = 1568
    const val ACCOUNT_ID_BYTES = 20

    // ---- live MASP v2/v3 shielded address codec (wallet PWA) ------------------------
    const val FORMAT_V1 = "v1"
    const val FORMAT_V2 = "v2"
    const val HRP_ZU2 = "zu2"
    const val HRP_ZUOT = "zuot"
    private const val V2_VERSION = 0x02
    private const val KEY_TYPE_STATIC = 0x01
    private const val KEY_TYPE_ONETIME = 0x02
    private const val PAYLOAD_V2_STATIC_BYTES = 35
    private const val PAYLOAD_V2_ONETIME_BYTES = 46

    /** BN254 scalar field modulus (Fr) — canonical key bytes must be in `(0, q)`. */
    private val FR_MODULUS = java.math.BigInteger(
        "21888242871839275222246405745257275088548364400416034343698204186575808495617",
    )

    enum class LecNetwork(val hrp: String, val tuHrp: String, val networkId: Int) {
        MAINNET("zu", "tu", 0x4C),
        TESTNET("zut", "tut", 0x54),
        DEVNET("zud", "tud", 0x44),
        REGTEST("zur", "tur", 0x52);

        companion object {
            fun fromHrp(hrp: String): LecNetwork? = entries.firstOrNull { it.hrp == hrp }
            fun fromTuHrp(hrp: String): LecNetwork? = entries.firstOrNull { it.tuHrp == hrp }
        }
    }

    sealed class Result {
        data class Valid(
            val network: LecNetwork,
            val hrp: String,
            val version: Int,
            val networkId: Int,
            val orchardDiversifier: ByteArray,
            val orchardPkD: ByteArray,
            val x25519Pk: ByteArray,
            val mlkemEk: ByteArray,
            val kemSuiteId: Int,
            val qk: ByteArray,
            val hasTransparentReceiver: Boolean,
            /** `"v1"` (legacy unified TLV) or `"v2"` (live MASP `zu21…` / `zuot1…`). */
            val format: String = FORMAT_V1,
            /** 32-byte owner key: `owner_pk` (static) or `pk_d` (one-time), v2 only. */
            val ownerPk: ByteArray? = null,
            /** 11-byte diversifier `d_i` for one-time `zuot1…` addresses (v2 only). */
            val diversifier: ByteArray? = null,
        ) : Result()

        data class Invalid(val code: String, val message: String) : Result()
    }

    /** True only for a strict, canonical `zu…` address of [network]. */
    fun isValid(address: String, network: LecNetwork): Boolean =
        validate(address, network) is Result.Valid

    /** True if the string carries a transparent HRP (`tu/tut/tud/tur`) — always rejected. */
    fun isTransparentPrefix(address: String): Boolean {
        val idx = address.lastIndexOf('1')
        if (idx <= 0) return false
        val hrp = address.substring(0, idx).lowercase()
        return LecNetwork.fromTuHrp(hrp) != null
    }

    fun validate(address: String, network: LecNetwork): Result {
        if (address.isEmpty() || address.length > MAX_ADDRESS_CHARS) {
            return Result.Invalid("E-0804", "address empty or too long")
        }
        for (c in address) {
            if (c.code < 33 || c.code > 126) return Result.Invalid("E-0804", "non-ascii or whitespace")
            if (c in 'A'..'Z') return Result.Invalid("E-0804", "uppercase not canonical (lowercase only)")
        }
        val sep = address.lastIndexOf('1')
        if (sep <= 0 || sep + 7 > address.length) {
            return Result.Invalid("E-0804", "missing bech32m separator or checksum")
        }
        val hrp = address.substring(0, sep)
        val dataPart = address.substring(sep + 1)
        if (LecNetwork.fromTuHrp(hrp) != null) {
            return Result.Invalid("E-0401", "transparent tu… address rejected: shielded zu… only")
        }
        // Live wallet PWA codec: static `zu21…` (HRP `zu2`) / one-time `zuot1…` (HRP `zuot`).
        if (hrp == HRP_ZU2 || hrp == HRP_ZUOT) {
            return validateV2(hrp, dataPart, network)
        }
        val hrpNetwork = LecNetwork.fromHrp(hrp)
            ?: return Result.Invalid("E-0804", "not a zu… / tu… address")
        if (hrpNetwork != network) {
            return Result.Invalid("E-0804", "wrong network HRP")
        }
        val payload = decodeBech32mPayload(hrp, dataPart)
            ?: return Result.Invalid("E-0804", "bech32m encoding or checksum mismatch")
        return parsePayload(payload, network)
    }

    /** Decodes a bech32m string (`hrp` + data part) to raw payload bytes, or null on any error. */
    private fun decodeBech32mPayload(hrp: String, dataPart: String): ByteArray? {
        val data = IntArray(dataPart.length)
        for (i in dataPart.indices) {
            val v = CHARSET.indexOf(dataPart[i])
            if (v < 0) return null
            data[i] = v
        }
        if (data.size < 6) return null
        if (polymod(hrpExpand(hrp) + data) != BECH32M_CONST) return null
        val payloadBits = data.copyOfRange(0, data.size - 6)
        return convertBits(payloadBits, 5, 8, pad = false)
    }

    /**
     * Live MASP v2/v3 wallet addresses (`zu21…` static / `zuot1…` one-time). Mirrors
     * `decodeShieldedAddress()` in `apps/web/packages/core/src/stealth-address.ts`.
     */
    private fun validateV2(hrp: String, dataPart: String, network: LecNetwork): Result {
        val payload = decodeBech32mPayload(hrp, dataPart)
            ?: return Result.Invalid("E-0804", "bech32m encoding or checksum mismatch")
        if (payload.size < 3) return Result.Invalid("E-0804", "shielded address payload is too short")
        val version = payload[0].toInt() and 0xFF
        if (version != V2_VERSION) {
            return Result.Invalid("E-0804", "unsupported shielded address version $version (expected 2)")
        }
        val netId = payload[1].toInt() and 0xFF
        if (netId != network.networkId) {
            return Result.Invalid(
                "E-0804",
                "address network_id 0x${netId.toString(16)} does not match expected " +
                    "${network.name.lowercase()} (0x${network.networkId.toString(16)}) — " +
                    "paste an address from the same network (wallet default: Testnet)",
            )
        }
        val keyType = payload[2].toInt() and 0xFF
        val empty = ByteArray(0)
        if (hrp == HRP_ZU2) {
            if (keyType != KEY_TYPE_STATIC) {
                return Result.Invalid("E-0804", "zu21… address must carry key type 0x01 (static owner_pk)")
            }
            if (payload.size != PAYLOAD_V2_STATIC_BYTES) {
                return Result.Invalid("E-0804", "static shielded address payload must be $PAYLOAD_V2_STATIC_BYTES B")
            }
            val ownerPk = payload.copyOfRange(3, 35)
            if (!isCanonicalNonZeroFr(ownerPk)) {
                return Result.Invalid("E-0804", "owner_pk must be a canonical non-zero BN254 Fr")
            }
            return Result.Valid(
                network = network,
                hrp = hrp,
                version = version,
                networkId = netId,
                orchardDiversifier = empty,
                orchardPkD = ownerPk,
                x25519Pk = empty,
                mlkemEk = empty,
                kemSuiteId = 0,
                qk = empty,
                hasTransparentReceiver = false,
                format = FORMAT_V2,
                ownerPk = ownerPk,
                diversifier = null,
            )
        }
        // One-time zuot1…
        if (keyType != KEY_TYPE_ONETIME) {
            return Result.Invalid("E-0804", "zuot1… address must carry key type 0x02 (one-time d || pk_d)")
        }
        if (payload.size != PAYLOAD_V2_ONETIME_BYTES) {
            return Result.Invalid("E-0804", "one-time shielded address payload must be $PAYLOAD_V2_ONETIME_BYTES B")
        }
        val d = payload.copyOfRange(3, 3 + DIVERSIFIER_BYTES)
        if (d.all { it == 0.toByte() }) {
            return Result.Invalid("E-0804", "diversifier must not be all-zero")
        }
        val pkD = payload.copyOfRange(3 + DIVERSIFIER_BYTES, 3 + DIVERSIFIER_BYTES + 32)
        if (!isCanonicalNonZeroFr(pkD)) {
            return Result.Invalid("E-0804", "pk_d must be a canonical non-zero BN254 Fr")
        }
        return Result.Valid(
            network = network,
            hrp = hrp,
            version = version,
            networkId = netId,
            orchardDiversifier = d,
            orchardPkD = pkD,
            x25519Pk = empty,
            mlkemEk = empty,
            kemSuiteId = 0,
            qk = empty,
            hasTransparentReceiver = false,
            format = FORMAT_V2,
            ownerPk = pkD,
            diversifier = d,
        )
    }

    /** True when the 32 little-endian bytes encode a canonical non-zero BN254 Fr value. */
    private fun isCanonicalNonZeroFr(bytes: ByteArray): Boolean {
        if (bytes.size != FIELD_BYTES) return false
        val bigEndian = ByteArray(FIELD_BYTES)
        for (i in 0 until FIELD_BYTES) bigEndian[i] = bytes[FIELD_BYTES - 1 - i]
        val v = java.math.BigInteger(1, bigEndian)
        return v.signum() > 0 && v < FR_MODULUS
    }

    private fun parsePayload(payload: ByteArray, network: LecNetwork): Result {
        if (payload.size < 2) return Result.Invalid("E-0804", "payload too short")
        if ((payload[0].toInt() and 0xFF) != 1) {
            return Result.Invalid("E-0804", "unsupported address version")
        }
        val networkId = payload[1].toInt() and 0xFF
        if (networkId != network.networkId) {
            return Result.Invalid("E-0804", "address network_id mismatch")
        }
        var pos = 2
        var lastType = 0
        var orchardD: ByteArray? = null
        var orchardPkD: ByteArray? = null
        var x25519Pk: ByteArray? = null
        var mlkemEk: ByteArray? = null
        var kemSuiteId = -1
        var qk: ByteArray? = null
        var hasTransparent = false
        while (pos < payload.size) {
            if (pos + 3 > payload.size) return Result.Invalid("E-0804", "truncated TLV header")
            val ty = payload[pos].toInt() and 0xFF
            val len = (payload[pos + 1].toInt() and 0xFF) or ((payload[pos + 2].toInt() and 0xFF) shl 8)
            pos += 3
            if (pos + len > payload.size) return Result.Invalid("E-0804", "truncated TLV value")
            val value = payload.copyOfRange(pos, pos + len)
            pos += len
            if (ty <= lastType) return Result.Invalid("E-0804", "receiver order/duplicate")
            lastType = ty
            when (ty) {
                1 -> {
                    if (len != DIVERSIFIER_BYTES + FIELD_BYTES) {
                        return Result.Invalid("E-0804", "orchard receiver length")
                    }
                    orchardD = value.copyOfRange(0, DIVERSIFIER_BYTES)
                    orchardPkD = value.copyOfRange(DIVERSIFIER_BYTES, DIVERSIFIER_BYTES + FIELD_BYTES)
                }
                2 -> {
                    if (len != X25519_PK_BYTES + MLKEM_EK_BYTES + 2) {
                        return Result.Invalid("E-0804", "pq hybrid receiver length")
                    }
                    x25519Pk = value.copyOfRange(0, X25519_PK_BYTES)
                    mlkemEk = value.copyOfRange(X25519_PK_BYTES, X25519_PK_BYTES + MLKEM_EK_BYTES)
                    val off = X25519_PK_BYTES + MLKEM_EK_BYTES
                    kemSuiteId = (value[off].toInt() and 0xFF) or ((value[off + 1].toInt() and 0xFF) shl 8)
                }
                3 -> {
                    if (len != 32) return Result.Invalid("E-0804", "qk receiver length")
                    qk = value
                }
                4 -> {
                    if (len != ACCOUNT_ID_BYTES) {
                        return Result.Invalid("E-0804", "transparent receiver length")
                    }
                    hasTransparent = true
                }
                else -> return Result.Invalid("E-0804", "unknown receiver type")
            }
        }
        if (orchardD == null) return Result.Invalid("E-0804", "missing orchard receiver")
        if (x25519Pk == null || mlkemEk == null) return Result.Invalid("E-0804", "missing pq receiver")
        if (qk == null) return Result.Invalid("E-0804", "missing qk receiver")
        return Result.Valid(
            network = network,
            hrp = network.hrp,
            version = 1,
            networkId = networkId,
            orchardDiversifier = orchardD,
            orchardPkD = orchardPkD!!,
            x25519Pk = x25519Pk,
            mlkemEk = mlkemEk,
            kemSuiteId = kemSuiteId,
            qk = qk,
            hasTransparentReceiver = hasTransparent,
            format = FORMAT_V1,
        )
    }

    private fun hrpExpand(hrp: String): IntArray {
        val out = IntArray(hrp.length * 2 + 1)
        for (i in hrp.indices) out[i] = hrp[i].code ushr 5
        out[hrp.length] = 0
        for (i in hrp.indices) out[hrp.length + 1 + i] = hrp[i].code and 31
        return out
    }

    private fun polymod(values: IntArray): Int {
        val gen = intArrayOf(0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
        var chk = 1
        for (v in values) {
            val b = chk ushr 25
            chk = ((chk and 0x01FFFFFF) shl 5) xor v
            for (i in 0 until 5) {
                if (((b ushr i) and 1) == 1) chk = chk xor gen[i]
            }
        }
        return chk
    }

    private fun convertBits(data: IntArray, from: Int, to: Int, pad: Boolean): ByteArray? {
        var acc = 0
        var bits = 0
        val maxv = (1 shl to) - 1
        val out = ArrayList<Byte>()
        for (v in data) {
            if ((v ushr from) != 0) return null
            acc = (acc shl from) or v
            bits += from
            while (bits >= to) {
                bits -= to
                out.add(((acc ushr bits) and maxv).toByte())
            }
        }
        if (pad) {
            if (bits > 0) out.add(((acc shl (to - bits)) and maxv).toByte())
        } else if (bits >= from || ((acc shl (to - bits)) and maxv) != 0) {
            return null
        }
        return out.toByteArray()
    }
}
