package com.lemonz.cloudminer.core

/**
 * Minimal strict JSON value model with a **deterministic canonical writer** that matches
 * `lec-json` (Rust) byte for byte: compact output, object keys sorted lexicographically,
 * no insignificant whitespace. The pool signs the canonical payload bytes, so both sides
 * must agree exactly.
 */
sealed class JsonVal {
    data object Null : JsonVal()    data class Bool(val value: Boolean) : JsonVal()
    data class Num(val value: Long) : JsonVal()
    /** Floating-point JSON number (Cloud-LEC worker/Supabase responses may contain decimals). */
    data class Frac(val value: Double) : JsonVal()
    data class Str(val value: String) : JsonVal()
    data class Arr(val items: List<JsonVal>) : JsonVal()
    data class Obj(val fields: Map<String, JsonVal>) : JsonVal()

    fun encode(): String {
        val sb = StringBuilder()
        write(sb)
        return sb.toString()
    }

    private fun write(sb: StringBuilder) {
        when (this) {
            Null -> sb.append("null")
            is Bool -> sb.append(if (value) "true" else "false")
            is Num -> sb.append(value.toString())
            is Frac -> sb.append(value.toString())
            is Str -> writeString(sb, value)
            is Arr -> {
                sb.append('[')
                items.forEachIndexed { i, v ->
                    if (i > 0) sb.append(',')
                    v.write(sb)
                }
                sb.append(']')
            }
            is Obj -> {
                sb.append('{')
                val keys = fields.keys.sorted()
                keys.forEachIndexed { i, k ->
                    if (i > 0) sb.append(',')
                    writeString(sb, k)
                    sb.append(':')
                    fields[k]!!.write(sb)
                }
                sb.append('}')
            }
        }
    }

    companion object {
        private fun writeString(sb: StringBuilder, s: String) {
            sb.append('"')
            for (c in s) {
                when (c) {
                    '"' -> sb.append("\\\"")
                    '\\' -> sb.append("\\\\")
                    '\n' -> sb.append("\\n")
                    '\r' -> sb.append("\\r")
                    '\t' -> sb.append("\\t")
                    '\b' -> sb.append("\\b")
                    '\u000C' -> sb.append("\\f")
                    else -> if (c.code < 0x20) {
                        sb.append("\\u")
                        sb.append(c.code.toString(16).padStart(4, '0'))
                    } else {
                        sb.append(c)
                    }
                }
            }
            sb.append('"')
        }

        fun parse(text: String): JsonVal {
            val p = Parser(text)
            p.skipWs()
            val v = p.parseValue()
            p.skipWs()
            if (!p.atEnd()) throw IllegalArgumentException("trailing JSON content")
            return v
        }

        fun obj(vararg pairs: Pair<String, JsonVal>): Obj = Obj(linkedMapOf(*pairs))
        fun str(s: String) = Str(s)
        fun num(n: Long) = Num(n)
        fun bool(b: Boolean) = Bool(b)
    }

    private class Parser(private val s: String) {
        private var i = 0

        fun atEnd(): Boolean = i >= s.length

        fun skipWs() {
            while (i < s.length && (s[i] == ' ' || s[i] == '\n' || s[i] == '\r' || s[i] == '\t')) i++
        }

        fun parseValue(): JsonVal {
            if (i >= s.length) throw IllegalArgumentException("unexpected end of JSON")
            return when (val c = s[i]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> Str(parseString())
                't' -> { expect("true"); Bool(true) }
                'f' -> { expect("false"); Bool(false) }
                'n' -> { expect("null"); Null }
                else -> if (c == '-' || c in '0'..'9') parseNumber() else throw IllegalArgumentException("bad JSON at $i")
            }
        }

        private fun expect(word: String) {
            if (!s.startsWith(word, i)) throw IllegalArgumentException("bad JSON literal at $i")
            i += word.length
        }

        private fun parseObject(): Obj {
            i++ // {
            skipWs()
            val map = LinkedHashMap<String, JsonVal>()
            if (i < s.length && s[i] == '}') {
                i++
                return Obj(map)
            }
            while (true) {
                skipWs()
                if (i >= s.length || s[i] != '"') throw IllegalArgumentException("expected key at $i")
                val k = parseString()
                skipWs()
                if (i >= s.length || s[i] != ':') throw IllegalArgumentException("expected ':' at $i")
                i++
                skipWs()
                val v = parseValue()
                if (map.containsKey(k)) throw IllegalArgumentException("duplicate key $k")
                map[k] = v
                skipWs()
                if (i >= s.length) throw IllegalArgumentException("unterminated object")
                when (s[i]) {
                    ',' -> i++
                    '}' -> { i++; return Obj(map) }
                    else -> throw IllegalArgumentException("expected ',' or '}' at $i")
                }
            }
        }

        private fun parseArray(): Arr {
            i++ // [
            skipWs()
            val items = ArrayList<JsonVal>()
            if (i < s.length && s[i] == ']') {
                i++
                return Arr(items)
            }
            while (true) {
                skipWs()
                items.add(parseValue())
                skipWs()
                if (i >= s.length) throw IllegalArgumentException("unterminated array")
                when (s[i]) {
                    ',' -> i++
                    ']' -> { i++; return Arr(items) }
                    else -> throw IllegalArgumentException("expected ',' or ']' at $i")
                }
            }
        }

        private fun parseString(): String {
            i++ // opening quote
            val sb = StringBuilder()
            while (i < s.length) {
                val c = s[i++]
                when (c) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (i >= s.length) throw IllegalArgumentException("bad escape")
                        when (val e = s[i++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (i + 4 > s.length) throw IllegalArgumentException("bad \\u escape")
                                val code = s.substring(i, i + 4).toInt(16)
                                sb.append(code.toChar())
                                i += 4
                            }
                            else -> throw IllegalArgumentException("unknown escape \\$e")
                        }
                    }
                    else -> if (c.code < 0x20) throw IllegalArgumentException("control char in string") else sb.append(c)
                }
            }
            throw IllegalArgumentException("unterminated string")
        }

        private fun parseNumber(): JsonVal {
            val start = i
            if (s[i] == '-') i++
            while (i < s.length && s[i] in '0'..'9') i++
            var fractional = false
            if (i < s.length && s[i] == '.') {
                fractional = true
                i++
                while (i < s.length && s[i] in '0'..'9') i++
            }
            if (i < s.length && (s[i] == 'e' || s[i] == 'E')) {
                fractional = true
                i++
                if (i < s.length && (s[i] == '+' || s[i] == '-')) i++
                while (i < s.length && s[i] in '0'..'9') i++
            }
            val text = s.substring(start, i)
            if (fractional) {
                val d = text.toDoubleOrNull() ?: throw IllegalArgumentException("bad number $text")
                return Frac(d)
            }
            return Num(text.toLongOrNull() ?: throw IllegalArgumentException("bad integer $text"))
        }
    }
}

// ---- Typed accessors used by the pool API models -------------------------------------------

fun JsonVal.fieldOrNull(name: String): JsonVal? = (this as? JsonVal.Obj)?.fields?.get(name)

fun JsonVal.field(name: String): JsonVal =
    fieldOrNull(name) ?: throw IllegalArgumentException("missing field $name")

fun JsonVal.str(name: String): String =
    (field(name) as? JsonVal.Str)?.value ?: throw IllegalArgumentException("field $name is not a string")

fun JsonVal.strOrNull(name: String): String? = (fieldOrNull(name) as? JsonVal.Str)?.value

fun JsonVal.long(name: String): Long =
    (field(name) as? JsonVal.Num)?.value ?: throw IllegalArgumentException("field $name is not an integer")

fun JsonVal.longOrNull(name: String): Long? = (fieldOrNull(name) as? JsonVal.Num)?.value

/** Numeric accessor accepting both integers ([JsonVal.Num]) and decimals ([JsonVal.Frac]). */
fun JsonVal.doubleOrNull(name: String): Double? = when (val v = fieldOrNull(name)) {
    is JsonVal.Num -> v.value.toDouble()
    is JsonVal.Frac -> v.value
    else -> null
}

fun JsonVal.bool(name: String): Boolean =
    (field(name) as? JsonVal.Bool)?.value ?: throw IllegalArgumentException("field $name is not a bool")

fun JsonVal.boolOrNull(name: String): Boolean? = (fieldOrNull(name) as? JsonVal.Bool)?.value

fun JsonVal.stringList(name: String): List<String> =
    ((field(name) as? JsonVal.Arr)?.items ?: throw IllegalArgumentException("field $name is not an array"))
        .map { (it as? JsonVal.Str)?.value ?: throw IllegalArgumentException("field $name has non-string item") }

fun JsonVal.arrayOrEmpty(name: String): List<JsonVal> =
    (fieldOrNull(name) as? JsonVal.Arr)?.items ?: emptyList()

