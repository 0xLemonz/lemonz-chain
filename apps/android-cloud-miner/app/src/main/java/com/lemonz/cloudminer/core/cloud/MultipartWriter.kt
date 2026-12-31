package com.lemonz.cloudminer.core

import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import java.util.Locale

/**
 * Byte-exact `multipart/form-data` writer for Cloudflare Workers script upload
 * (Blueprint §3.3). No third-party multipart library is used.
 *
 * Part format:
 * ```
 * --boundary\r\n
 * Content-Disposition: form-data; name="metadata"\r\n
 * Content-Type: application/json\r\n
 * \r\n
 * <json>\r\n
 * ...
 * --boundary--\r\n
 * ```
 * Module parts carry `; filename="worker.mjs"` and the exact module content type
 * (`application/javascript+module` / `application/wasm`) — wrong types make Cloudflare
 * reject the upload (`unexpected token 'export'`).
 */
object MultipartWriter {
    const val CRLF: String = "\r\n"
    const val CONTENT_TYPE_JSON: String = "application/json"
    const val CONTENT_TYPE_JS_MODULE: String = "application/javascript+module"
    const val CONTENT_TYPE_WASM: String = "application/wasm"

    data class Part(
        val name: String,
        val filename: String?,
        val contentType: String,
        val bytes: ByteArray,
    )

    data class Encoded(
        val contentType: String,
        val body: ByteArray,
        val boundary: String,
    )

    fun randomBoundary(random: SecureRandom = SecureRandom()): String {
        val bytes = ByteArray(16)
        random.nextBytes(bytes)
        val sb = StringBuilder("----lec")
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            sb.append(HEX[v ushr 4])
            sb.append(HEX[v and 0x0F])
        }
        return sb.toString()
    }

    fun encode(parts: List<Part>, boundary: String = randomBoundary()): Encoded {
        require(parts.isNotEmpty()) { "multipart body requires at least one part" }
        require(boundary.length in 8..70) { "invalid boundary length" }
        require(boundary.all { it.isLetterOrDigit() || it == '-' }) { "invalid boundary characters" }
        val out = ByteArrayOutputStream()
        for (part in parts) {
            require(part.name.isNotEmpty() && isSafeToken(part.name)) { "invalid part name" }
            val filename = part.filename
            if (filename != null) require(filename.isNotEmpty() && isSafeToken(filename)) { "invalid part filename" }
            out.write("--$boundary$CRLF".toByteArray(Charsets.UTF_8))
            val disposition = if (filename != null) {
                "Content-Disposition: form-data; name=\"${part.name}\"; filename=\"$filename\""
            } else {
                "Content-Disposition: form-data; name=\"${part.name}\""
            }
            out.write("$disposition$CRLF".toByteArray(Charsets.UTF_8))
            out.write("Content-Type: ${part.contentType}$CRLF$CRLF".toByteArray(Charsets.UTF_8))
            out.write(part.bytes)
            out.write(CRLF.toByteArray(Charsets.UTF_8))
        }
        out.write("--$boundary--$CRLF".toByteArray(Charsets.UTF_8))
        return Encoded(
            contentType = "multipart/form-data; boundary=$boundary",
            body = out.toByteArray(),
            boundary = boundary,
        )
    }

    private fun isSafeToken(value: String): Boolean =
        value.none { it == '\r' || it == '\n' || it == '"' || it == '\\' || it.code < 0x20 }

    private val HEX = "0123456789abcdef".toCharArray()

    @Suppress("unused")
    private fun lower(s: String): String = s.lowercase(Locale.US)
}
