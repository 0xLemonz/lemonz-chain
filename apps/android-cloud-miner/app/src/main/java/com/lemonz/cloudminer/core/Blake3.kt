package com.lemonz.cloudminer.core

/**
 * Pure-Kotlin BLAKE3 (32-byte output, plain and keyed modes).
 *
 * The pool API signs BLAKE3 domain-separated digests (`LecHash`), so the Android client
 * needs a self-contained implementation that matches the Rust `blake3` crate byte for byte.
 * Vectors (plain + keyed, up to 2,600-byte inputs) live in `tools/vectors.json` and are
 * asserted by `Blake3Test`.
 */
object Blake3 {
    private val IV = intArrayOf(
        0x6A09E667, -0x4498517B, 0x3C6EF372, -0x5AB00AC6,
        0x510E527F, -0x64FA9774, 0x1F83D9AB, 0x5BE0CD19,
    )

    private val MSG_PERMUTATION = intArrayOf(2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)

    private const val CHUNK_START = 1
    private const val CHUNK_END = 2
    private const val PARENT = 4
    private const val ROOT = 8
    private const val KEYED_HASH = 16

    /** Plain BLAKE3-256 of [input]. */
    fun hash(input: ByteArray): ByteArray = Engine(null, 0).run(input)

    /** Keyed BLAKE3-256 (key = 32 bytes) of [input]. */
    fun keyedHash(key: ByteArray, input: ByteArray): ByteArray {
        require(key.size == 32) { "BLAKE3 key must be 32 bytes" }
        val keyWords = IntArray(8) { i -> le32(key, i * 4) }
        return Engine(keyWords, KEYED_HASH).run(input)
    }

    fun hex(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            sb.append("0123456789abcdef"[v ushr 4])
            sb.append("0123456789abcdef"[v and 0x0F])
        }
        return sb.toString()
    }

    private fun le32(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xFF) or
            ((b[off + 1].toInt() and 0xFF) shl 8) or
            ((b[off + 2].toInt() and 0xFF) shl 16) or
            ((b[off + 3].toInt() and 0xFF) shl 24)

    private fun rotr(x: Int, n: Int): Int = (x ushr n) or (x shl (32 - n))

    private fun g(v: IntArray, a: Int, b: Int, c: Int, d: Int, mx: Int, my: Int) {
        v[a] = v[a] + v[b] + mx
        v[d] = rotr(v[d] xor v[a], 16)
        v[c] = v[c] + v[d]
        v[b] = rotr(v[b] xor v[c], 12)
        v[a] = v[a] + v[b] + my
        v[d] = rotr(v[d] xor v[a], 8)
        v[c] = v[c] + v[d]
        v[b] = rotr(v[b] xor v[c], 7)
    }

    private fun compress(
        cv: IntArray,
        blockWords: IntArray,
        counter: Long,
        blockLen: Int,
        flags: Int,
    ): IntArray {
        val state = IntArray(16)
        System.arraycopy(cv, 0, state, 0, 8)
        state[8] = IV[0]
        state[9] = IV[1]
        state[10] = IV[2]
        state[11] = IV[3]
        state[12] = (counter and 0xFFFFFFFFL).toInt()
        state[13] = (counter ushr 32).toInt()
        state[14] = blockLen
        state[15] = flags
        val m = blockWords.copyOf()
        for (round in 0 until 7) {
            // Columns.
            g(state, 0, 4, 8, 12, m[0], m[1])
            g(state, 1, 5, 9, 13, m[2], m[3])
            g(state, 2, 6, 10, 14, m[4], m[5])
            g(state, 3, 7, 11, 15, m[6], m[7])
            // Diagonals.
            g(state, 0, 5, 10, 15, m[8], m[9])
            g(state, 1, 6, 11, 12, m[10], m[11])
            g(state, 2, 7, 8, 13, m[12], m[13])
            g(state, 3, 4, 9, 14, m[14], m[15])
            if (round < 6) {
                val permuted = IntArray(16)
                for (i in 0 until 16) permuted[i] = m[MSG_PERMUTATION[i]]
                System.arraycopy(permuted, 0, m, 0, 16)
            }
        }
        val out = IntArray(16)
        for (i in 0 until 8) {
            out[i] = state[i] xor state[i + 8]
            out[i + 8] = state[i + 8] xor cv[i]
        }
        return out
    }

    private class Output(
        val inputCv: IntArray,
        val blockWords: IntArray,
        val counter: Long,
        val blockLen: Int,
        val flags: Int,
    ) {
        fun chainingValue(): IntArray =
            compress(inputCv, blockWords, counter, blockLen, flags).copyOfRange(0, 8)

        fun rootOutputBytes(outLen: Int): ByteArray {
            val words = compress(inputCv, blockWords, counter, blockLen, flags or ROOT)
            val out = ByteArray(outLen)
            var i = 0
            while (i < outLen) {
                val w = words[i / 4]
                for (j in 0 until 4) {
                    if (i + j < outLen) {
                        out[i + j] = ((w ushr (8 * j)) and 0xFF).toByte()
                    }
                }
                i += 4
            }
            return out
        }
    }

    private class Engine(private val key: IntArray?, private val baseFlags: Int) {
        private val cv0: IntArray get() = key ?: IV

        fun run(input: ByteArray): ByteArray {
            val chunkCount = maxOf(1, (input.size + 1023) / 1024)
            val stack = ArrayList<IntArray>()
            var totalChunks = 0L

            for (i in 0 until chunkCount - 1) {
                val start = i * 1024
                val len = minOf(1024, input.size - start)
                val cv = chunkOutput(input, start, len, i.toLong()).chainingValue()
                totalChunks += 1
                var merged = cv
                var count = totalChunks
                while (count and 1L == 0L) {
                    val left = stack.removeAt(stack.size - 1)
                    merged = parentOutput(left, merged).chainingValue()
                    count = count ushr 1
                }
                stack.add(merged)
            }
            // Last chunk (possibly empty).
            val lastStart = (chunkCount - 1) * 1024
            val lastLen = maxOf(0, input.size - lastStart)
            var output = chunkOutput(input, lastStart, lastLen, (chunkCount - 1).toLong())
            while (stack.isNotEmpty()) {
                val left = stack.removeAt(stack.size - 1)
                output = parentOutput(left, output.chainingValue())
            }
            return output.rootOutputBytes(32)
        }

        private fun chunkOutput(input: ByteArray, start: Int, len: Int, counter: Long): Output {
            val numBlocks = maxOf(1, (len + 63) / 64)
            var cv = cv0.copyOf()
            var output: Output? = null
            for (b in 0 until numBlocks) {
                val blockLen = if (b < numBlocks - 1) 64 else len - b * 64
                val block = ByteArray(64)
                if (blockLen > 0) {
                    System.arraycopy(input, start + b * 64, block, 0, blockLen)
                }
                val words = IntArray(16) { w -> le32(block, w * 4) }
                var flags = baseFlags
                if (b == 0) flags = flags or CHUNK_START
                val isLast = b == numBlocks - 1
                if (isLast) flags = flags or CHUNK_END
                output = Output(cv, words, counter, blockLen, flags)
                if (!isLast) {
                    cv = output.chainingValue()
                }
            }
            return output!!
        }

        private fun parentOutput(leftCv: IntArray, rightCv: IntArray): Output {
            val words = IntArray(16)
            System.arraycopy(leftCv, 0, words, 0, 8)
            System.arraycopy(rightCv, 0, words, 8, 8)
            return Output(cv0.copyOf(), words, 0L, 64, baseFlags or PARENT)
        }
    }
}
