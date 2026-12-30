package com.lemonz.cloudminer.core

/**
 * LEC domain-separated hashing and pool signed-request digests (must match the Rust
 * `lec-pool` coordinator byte for byte).
 *
 * * `D(name) = BLAKE3("Lemonz LEC v1: " || name)` — 32-byte domain key.
 * * `domainHash(name, parts…) = keyedBLAKE3(D(name) || part1 || …)`.
 * * Registration digest:
 *   `domainHash("LEC-pool-v1-register", [networkId, scheme], pk, payoutAddress,
 *   deviceName, nonce_le64, timestamp_le64)`.
 * * Request digest:
 *   `domainHash("LEC-pool-v1-request", method, path, BLAKE3(body), nonce_le64, timestamp_le64)`.
 * * Device id: `hex(domainHash("LEC-pool-v1-device", [scheme], pk)[0..16])`.
 */
object LecHash {
    private val DOMAIN_PREFIX = "Lemonz LEC v1: ".toByteArray(Charsets.UTF_8)

    const val SCHEME_ECDSA_P256: Int = 2
    const val SCHEME_ED25519: Int = 1

    fun domainKey(name: String): ByteArray =
        Blake3.hash(DOMAIN_PREFIX + name.toByteArray(Charsets.UTF_8))

    fun domainHash(name: String, vararg parts: ByteArray): ByteArray {
        val key = domainKey(name)
        val out = java.io.ByteArrayOutputStream()
        for (p in parts) out.write(p)
        return Blake3.keyedHash(key, out.toByteArray())
    }

    private fun le64(v: Long): ByteArray {
        val b = ByteArray(8)
        for (i in 0 until 8) b[i] = ((v ushr (8 * i)) and 0xFF).toByte()
        return b
    }

    private fun concat(vararg parts: ByteArray): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        for (p in parts) out.write(p)
        return out.toByteArray()
    }

    fun registrationDigest(
        networkId: Int,
        schemeByte: Int,
        publicKey: ByteArray,
        payoutAddress: String,
        deviceName: String,
        nonce: Long,
        timestamp: Long,
    ): ByteArray = domainHash(
        "LEC-pool-v1-register",
        byteArrayOf(networkId.toByte(), schemeByte.toByte()),
        publicKey,
        payoutAddress.toByteArray(Charsets.UTF_8),
        deviceName.toByteArray(Charsets.UTF_8),
        le64(nonce),
        le64(timestamp),
    )

    fun requestDigest(
        method: String,
        path: String,
        body: ByteArray,
        nonce: Long,
        timestamp: Long,
    ): ByteArray = domainHash(
        "LEC-pool-v1-request",
        method.toByteArray(Charsets.UTF_8),
        path.toByteArray(Charsets.UTF_8),
        Blake3.hash(body),
        le64(nonce),
        le64(timestamp),
    )

    fun deriveDeviceId(schemeByte: Int, publicKey: ByteArray): String {
        val h = domainHash("LEC-pool-v1-device", byteArrayOf(schemeByte.toByte()), publicKey)
        return Blake3.hex(h.copyOfRange(0, 16))
    }

    /** Build the canonical payload bytes signed by the device key. */
    fun canonicalPayload(payload: JsonVal): ByteArray =
        payload.encode().toByteArray(Charsets.UTF_8)

    /** Build the `{auth, payload}` request envelope bytes. */
    @Suppress("UNUSED_PARAMETER")
    fun envelope(
        deviceId: String,
        nonce: Long,
        timestamp: Long,
        signatureHex: String,
        payload: JsonVal,
    ): String = JsonVal.obj(
        "auth" to JsonVal.obj(
            "device_id" to JsonVal.str(deviceId),
            "nonce" to JsonVal.num(nonce),
            "timestamp" to JsonVal.num(timestamp),
            "signature" to JsonVal.str(signatureHex),
        ),
        "payload" to payload,
    ).encode()

    fun concatBytes(vararg parts: ByteArray): ByteArray = concat(*parts)
}
