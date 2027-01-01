package com.lemonz.cloudminer.core

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.util.Locale
import javax.net.ssl.HttpsURLConnection

/**
 * Strict https-only host allowlist for Cloud-LEC Phase 7 (Blueprint §8.1 S-03, §8.4).
 *
 * Only the three deploy targets are reachable:
 *   - `api.cloudflare.com`
 *   - `api.supabase.com`
 *   - `*.workers.dev` (any `<script>.<subdomain>.workers.dev` host)
 *
 * No Lemonz server, no arbitrary host, no plaintext http, no userinfo.
 */
object CloudHostAllowlist {
    val EXACT_HOSTS: Set<String> = setOf("api.cloudflare.com", "api.supabase.com")
    const val WORKERS_DEV_SUFFIX: String = ".workers.dev"

    fun isAllowedHost(host: String): Boolean {
        val h = host.lowercase(Locale.US)
        if (h in EXACT_HOSTS) return true
        if (!h.endsWith(WORKERS_DEV_SUFFIX)) return false
        val prefix = h.removeSuffix(WORKERS_DEV_SUFFIX)
        if (prefix.isEmpty()) return false
        val labels = prefix.split(".")
        if (labels.size > 3) return false
        return labels.all { label ->
            label.isNotEmpty() &&
                label.length <= 63 &&
                label.all { c -> (c in 'a'..'z') || (c in '0'..'9') || c == '-' } &&
                !label.startsWith('-') && !label.endsWith('-')
        }
    }

    /** Validates a full URL against the policy; returns the parsed URI or throws E-0706. */
    fun validateUrl(url: String): URI {
        val uri = try {
            URI(url)
        } catch (e: Exception) {
            throw CloudApiException(CloudErrorCodes.E_0706, "malformed URL rejected", retryable = false)
        }
        val scheme = uri.scheme?.lowercase(Locale.US)
        if (scheme != "https") {
            throw CloudApiException(CloudErrorCodes.E_0706, "cleartext or non-https URL rejected", retryable = false)
        }
        if (uri.rawUserInfo != null) {
            throw CloudApiException(CloudErrorCodes.E_0706, "credentials in URL rejected", retryable = false)
        }
        if (uri.port != -1 && uri.port != 443) {
            throw CloudApiException(CloudErrorCodes.E_0706, "non-standard port rejected", retryable = false)
        }
        val host = uri.host ?: throw CloudApiException(CloudErrorCodes.E_0706, "empty host rejected", retryable = false)
        if (!isAllowedHost(host)) {
            throw CloudApiException(
                CloudErrorCodes.E_0706,
                "host is not in the Cloud-LEC allowlist (api.cloudflare.com, api.supabase.com, *.workers.dev)",
                retryable = false,
            )
        }
        return uri
    }

    fun workerUrl(scriptName: String, subdomain: String): String =
        "https://$scriptName.$subdomain.workers.dev"
}

/**
 * Redacts every credential shape that could ever reach an error, log or UI string
 * (S-04): `Bearer …`, `Authorization: …`, `sbp_*`, `sbp_fc*`, `cf_*`, `CF_*` and
 * `NODE_KEY=…` / `MINER_SECRET_SEED=…` / `SUPABASE_SERVICE_ROLE_KEY=…` pairs.
 */
object CloudRedactor {
    private val bearer = Regex("(?i)\\bBearer\\s+[A-Za-z0-9._~+/=\\-]+")
    private val authorization = Regex("(?i)\\bAuthorization\\s*[:=]\\s*[^\\s,;\"}]+")
    private val supabaseToken = Regex("\\bsbp_(?:fc)?[A-Za-z0-9_\\-]{4,}")
    private val cloudflareToken = Regex("\\b(?:cf|CF)_[A-Za-z0-9_\\-]{6,}")
    private val secretPair = Regex(
        "(?i)\\b(node_key|miner_secret_seed|supabase_service_role_key|cf_analytics_token)" +
            "\\s*[:=]\\s*[^\\s,;\"}]+",
    )

    fun redact(text: String): String {
        var out = text
        out = bearer.replace(out, "Bearer [REDACTED]")
        out = authorization.replace(out, "Authorization: [REDACTED]")
        out = secretPair.replace(out, "$1=[REDACTED]")
        out = supabaseToken.replace(out, "[REDACTED]")
        out = cloudflareToken.replace(out, "[REDACTED]")
        return out
    }

    fun redactHeaders(headers: Map<String, String>): Map<String, String> =
        headers.mapValues { (_, v) -> if (v.contains("Bearer", ignoreCase = true)) "Bearer [REDACTED]" else redact(v) }
}

/**
 * Transport abstraction for Cloud-LEC API calls. Tests inject a fake; production uses
 * [AndroidCloudHttpTransport]. `authorization` is passed as `CharArray` so the transport
 * can zeroize its scratch copy in `finally` (S-05).
 */
interface CloudHttpTransport {
    fun execute(
        method: String,
        url: String,
        headers: Map<String, String>,
        body: ByteArray?,
        authorization: CharArray?,
    ): HttpResponse
}

/**
 * Policy-enforcing wrapper around any [CloudHttpTransport]:
 * * validates https + host allowlist BEFORE any connection is opened;
 * * strips caller-supplied `Authorization` / `Cookie` headers (the token is only passed
 *   through the dedicated `CharArray` argument);
 * * rejects every 3xx (`E-0706`) — redirects are never followed;
 * * maps low-level failures to [CloudApiException] `E-0706` with a redacted message;
 * * zeroizes the passed `CharArray` token in `finally` (S-05) — callers hand over a
 *   disposable copy so the token cannot survive even on the error path.
 */
class CloudApiTransport(
    private val delegate: CloudHttpTransport,
) : CloudHttpTransport {
    override fun execute(
        method: String,
        url: String,
        headers: Map<String, String>,
        body: ByteArray?,
        authorization: CharArray?,
    ): HttpResponse {
        CloudHostAllowlist.validateUrl(url)
        val safeHeaders = LinkedHashMap<String, String>()
        for ((k, v) in headers) {
            if (k.equals("authorization", ignoreCase = true)) continue
            if (k.equals("cookie", ignoreCase = true)) continue
            safeHeaders[k] = v
        }
        try {
            val resp = try {
                delegate.execute(method.uppercase(Locale.US), url, safeHeaders, body, authorization)
            } catch (e: CloudApiException) {
                throw e
            } catch (e: Exception) {
                val raw = e.message ?: e.javaClass.simpleName
                throw CloudApiException(
                    CloudErrorCodes.E_0706,
                    "network error: ${CloudRedactor.redact(raw)}",
                    retryable = true,
                )
            }
            if (resp.status in 300..399 && resp.status != 304) {
                throw CloudApiException(
                    CloudErrorCodes.E_0706,
                    "redirect rejected (HTTP ${resp.status}): redirects are never followed",
                    httpStatus = resp.status,
                    retryable = false,
                )
            }
            return resp
        } finally {
            authorization?.fill('\u0000')
        }
    }
}

/**
 * Production transport: `HttpsURLConnection` with the platform trust store (system CAs
 * only — `network_security_config.xml` forbids user CAs and cleartext), manual redirects
 * disabled, 10 s connect / 30 s read timeouts, response body capped at 4 MiB.
 */
class AndroidCloudHttpTransport(
    private val connectTimeoutMs: Int = 10_000,
    private val readTimeoutMs: Int = 30_000,
) : CloudHttpTransport {
    override fun execute(
        method: String,
        url: String,
        headers: Map<String, String>,
        body: ByteArray?,
        authorization: CharArray?,
    ): HttpResponse {
        // Defense in depth: the wrapper already validated, re-check before connecting.
        CloudHostAllowlist.validateUrl(url)
        val conn = URL(url).openConnection() as HttpsURLConnection
        try {
            conn.connectTimeout = connectTimeoutMs
            conn.readTimeout = readTimeoutMs
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            conn.requestMethod = method
            for ((k, v) in headers) {
                if (k.equals("cookie", ignoreCase = true)) continue
                if (k.equals("authorization", ignoreCase = true)) continue
                conn.setRequestProperty(k, v)
            }
            if (authorization != null) {
                conn.setRequestProperty("Authorization", "Bearer " + String(authorization))
            }
            if (body != null) {
                conn.doOutput = true
                conn.setFixedLengthStreamingMode(body.size)
                conn.outputStream.use { it.write(body) }
            }
            val status = conn.responseCode
            val stream = if (status in 200..299) conn.inputStream else conn.errorStream
            val bytes = stream?.use { readCapped(it, MAX_BODY_BYTES) } ?: ByteArray(0)
            val headerMap = HashMap<String, String>()
            for ((k, v) in conn.headerFields) {
                if (k != null && v.isNotEmpty()) headerMap[k.lowercase(Locale.US)] = v.joinToString(",")
            }
            return HttpResponse(status, headerMap, bytes)
        } catch (e: CloudApiException) {
            throw e
        } catch (e: javax.net.ssl.SSLException) {
            throw CloudApiException(
                CloudErrorCodes.E_0706,
                "TLS failure: ${CloudRedactor.redact(e.message ?: "")}",
                retryable = true,
            )
        } catch (e: IOException) {
            throw CloudApiException(
                CloudErrorCodes.E_0706,
                "network error: ${CloudRedactor.redact(e.message ?: "")}",
                retryable = true,
            )
        } finally {
            conn.disconnect()
        }
    }

    private fun readCapped(input: InputStream, cap: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            total += n
            if (total > cap) {
                throw CloudApiException(CloudErrorCodes.E_0706, "response exceeds $cap bytes", retryable = false)
            }
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    companion object {
        const val MAX_BODY_BYTES: Int = 4 * 1024 * 1024
    }
}

/** Small JSON/bytes helpers shared by the cloud API clients. */
internal object CloudApiCodec {
    fun utf8(bytes: ByteArray): String = String(bytes, Charsets.UTF_8)

    fun parseJson(text: String): JsonVal = try {
        JsonVal.parse(text)
    } catch (e: Exception) {
        throw CloudApiException(CloudErrorCodes.E_0706, "malformed JSON response", retryable = false)
    }

    fun parseJsonOrNull(text: String): JsonVal? = try {
        JsonVal.parse(text)
    } catch (e: Exception) {
        null
    }

    fun bodyBytes(json: String): ByteArray = json.toByteArray(Charsets.UTF_8)
}
