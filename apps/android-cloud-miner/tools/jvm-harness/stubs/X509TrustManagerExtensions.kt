package android.net.http

import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.X509TrustManager

/**
 * JVM harness stand-in for the Android framework class
 * `android.net.http.X509TrustManagerExtensions` (present on device since API 17).
 *
 * Only the hostname-aware `checkServerTrusted(chain, authType, host)` signature exists
 * here so [com.lemonz.cloudminer.core.AndroidHostTrustVerifier] compiles without the
 * Android SDK. On device the framework class performs the real hostname-aware chain
 * validation; the JVM unit tests inject a fake HostnameAwareChainVerifier through
 * SpkiPinningTrustManager's verifierFactory instead of relying on this stub.
 */
class X509TrustManagerExtensions(private val trustManager: X509TrustManager) {
    @Throws(CertificateException::class)
    fun checkServerTrusted(
        chain: Array<X509Certificate>,
        authType: String,
        host: String,
    ): List<X509Certificate> {
        if (host.isBlank()) throw CertificateException("hostname-aware verification requires a non-empty host")
        trustManager.checkServerTrusted(chain, authType)
        return chain.toList()
    }
}
