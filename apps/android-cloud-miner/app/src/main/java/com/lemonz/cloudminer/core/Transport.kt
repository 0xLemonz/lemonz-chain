package com.lemonz.cloudminer.core

import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/** A single HTTP response (status, lowercase headers, raw body). */
data class HttpResponse(
    val status: Int,
    val headers: Map<String, String>,
    val body: ByteArray,
)

/** Transport blocked fail-closed (pin mismatch, expired config, missing FFI…). */
class TransportBlockedException(val code: String, message: String) : IOException(message)

/** Fail-closed transport abstraction (real pinned TLS in production, fake in tests). */
interface HttpTransport {
    /** Execute a request; MUST throw [TransportBlockedException] instead of connecting when blocked. */
    fun execute(
        method: String,
        url: String,
        headers: Map<String, String>,
        body: ByteArray?,
        allowedSpkiPinsHex: Set<String>,
    ): HttpResponse
}

/** Computes the SPKI SHA-256 pin of a certificate (DER-encoded SubjectPublicKeyInfo). */
object SpkiPins {
    fun spkiSha256Hex(cert: X509Certificate): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) {
            val v = b.toInt() and 0xFF
            sb.append("0123456789abcdef"[v ushr 4])
            sb.append("0123456789abcdef"[v and 0x0F])
        }
        return sb.toString()
    }
}

/**
 * Trust manager that first runs the platform chain validation and then requires the leaf
 * (or any chain element) SPKI SHA-256 to be in the active pin set. No user CAs, no bypass.
 */
class SpkiPinningTrustManager(
    private val allowedPinsHex: Set<String>,
) : X509TrustManager {
    private val platform: X509TrustManager = platformTrustManager()

    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        throw CertificateException("client certificates are not accepted")
    }

    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        if (chain.isNullOrEmpty()) throw CertificateException("E-0510 empty certificate chain")
        platform.checkServerTrusted(chain, authType)
        if (allowedPinsHex.isEmpty()) throw CertificateException("E-0510 no active SPKI pins")
        val matched = chain.any { SpkiPins.spkiSha256Hex(it) in allowedPinsHex }
        if (!matched) throw CertificateException("E-0510 SPKI pin mismatch")
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = platform.acceptedIssuers

    companion object {
        private fun platformTrustManager(): X509TrustManager {
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            tmf.init(null as java.security.KeyStore?)
            return tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
        }
    }
}

/**
 * Fail-closed TLS transport over `HttpsURLConnection`:
 * * HTTPS only (cleartext rejected locally and in the manifest);
 * * manual redirects disabled, no cookies, no connection reuse surprises;
 * * SPKI dual-pinning through [SpkiPinningTrustManager] with the active pin set;
 * * 10 s connect / 15 s read timeouts; response body capped at 64 KiB.
 */
class PinnedTlsTransport(
    private val connectTimeoutMs: Int = 10_000,
    private val readTimeoutMs: Int = 15_000,
) : HttpTransport {
    override fun execute(
        method: String,
        url: String,
        headers: Map<String, String>,
        body: ByteArray?,
        allowedSpkiPinsHex: Set<String>,
    ): HttpResponse {
        if (!url.startsWith("https://")) {
            throw TransportBlockedException("E-0202", "cleartext URL rejected: $url")
        }
        if (allowedSpkiPinsHex.isEmpty()) {
            throw TransportBlockedException("E-0510", "no active SPKI pin")
        }
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf<X509TrustManager>(SpkiPinningTrustManager(allowedSpkiPinsHex)), null)
        val conn = URL(url).openConnection() as HttpsURLConnection
        try {
            conn.sslSocketFactory = ctx.socketFactory
            conn.connectTimeout = connectTimeoutMs
            conn.readTimeout = readTimeoutMs
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            conn.requestMethod = method
            // Explicitly no Cookie header is added and no CookieHandler is consulted.
            for ((k, v) in headers) {
                if (k.equals("cookie", ignoreCase = true)) continue
                conn.setRequestProperty(k, v)
            }
            if (body != null) {
                conn.doOutput = true
                conn.setFixedLengthStreamingMode(body.size)
                conn.outputStream.use { it.write(body) }
            }
            val status = conn.responseCode
            val stream = if (status in 200..299) conn.inputStream else conn.errorStream
            val bytes = stream?.use { readCapped(it, 65_536) } ?: ByteArray(0)
            val headerMap = HashMap<String, String>()
            for ((k, v) in conn.headerFields) {
                if (k != null && v.isNotEmpty()) headerMap[k.lowercase()] = v.joinToString(",")
            }
            return HttpResponse(status, headerMap, bytes)
        } catch (e: TransportBlockedException) {
            throw e
        } catch (e: javax.net.ssl.SSLException) {
            val msg = e.message ?: "TLS failure"
            val code = if (msg.contains("E-0510")) "E-0510" else "E-0202"
            throw TransportBlockedException(code, msg)
        } catch (e: IOException) {
            throw TransportBlockedException("E-0202", e.message ?: "network error")
        } finally {
            conn.disconnect()
        }
    }

    private fun readCapped(input: java.io.InputStream, cap: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(4096)
        var total = 0
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            total += n
            if (total > cap) throw TransportBlockedException("E-0202", "response exceeds $cap bytes")
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }
}

/**
 * Bridge to the Rust `lec-mobile-ffi` library for OHTTP (HPKE seal/open + binary HTTP),
 * which is the cryptographic core mandated by Blueprint §8.6.1. Without the native library
 * the client is **fail-closed** (`E-0202`): it never silently downgrades to unpinned HTTP.
 */
object MobileFfi {
    private val loadResult: Throwable? = try {
        System.loadLibrary("lemonz_mobile")
        null
    } catch (t: Throwable) {
        t
    }

    fun isAvailable(): Boolean = loadResult == null

    /** Returns the redispatched (sealed) OHTTP request bytes or throws blocked. */
    fun sealOhttpRequest(
        encodedConfigListHex: String,
        bucket: Int,
        method: String,
        authority: String,
        path: String,
        contentType: String,
        payload: ByteArray,
    ): ByteArray {
        if (loadResult != null) {
            throw TransportBlockedException(
                "E-0202",
                "OHTTP requires lec-mobile-ffi (HPKE/bhttp) on this device",
            )
        }
        return nativeSealOhttpRequest(
            encodedConfigListHex, bucket, method, authority, path, contentType, payload,
        ) ?: throw TransportBlockedException("E-0202", "OHTTP seal failed")
    }

    fun openOhttpResponse(sealedResponse: ByteArray): ByteArray {
        if (loadResult != null) {
            throw TransportBlockedException(
                "E-0202",
                "OHTTP requires lec-mobile-ffi (HPKE/bhttp) on this device",
            )
        }
        return nativeOpenOhttpResponse(sealedResponse)
            ?: throw TransportBlockedException("E-0202", "OHTTP open failed")
    }

    @JvmStatic
    private external fun nativeSealOhttpRequest(
        encodedConfigListHex: String,
        bucket: Int,
        method: String,
        authority: String,
        path: String,
        contentType: String,
        payload: ByteArray,
    ): ByteArray?

    @JvmStatic
    private external fun nativeOpenOhttpResponse(sealedResponse: ByteArray): ByteArray?
}
