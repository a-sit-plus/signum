package at.asitplus.signum.indispensable.cosef.io

import at.asitplus.signum.indispensable.cosef.io.CborRawParser.MAJOR_ARRAY
import at.asitplus.signum.indispensable.cosef.io.CborRawParser.MAJOR_BYTES
import at.asitplus.signum.indispensable.cosef.io.CborRawParser.MAJOR_MAP
import at.asitplus.signum.indispensable.cosef.io.CborRawParser.MAJOR_NEGATIVE
import at.asitplus.signum.indispensable.cosef.io.CborRawParser.MAJOR_TAG
import at.asitplus.signum.indispensable.cosef.io.CborRawParser.MAJOR_TEXT
import at.asitplus.signum.indispensable.cosef.io.CborRawParser.MAJOR_UNSIGNED
import kotlinx.serialization.SerializationException

/**
 * A validated CBOR data item, tags included, as the range [start] until [end] (exclusive) of a shared [buffer]: the
 * parser behind [CborRaw].
 *
 * Views are cheap: nested items ([items], [entries], [get], [untagged]) are views into the same buffer. That is also
 * why they stay internal. A view keeps its whole buffer alive and reads whatever the buffer holds, so it must not
 * outlive the decode it serves, nor be stored in a field. Whatever leaves this module becomes a [CborRaw] through
 * [toCborRaw], which copies exactly the item's bytes.
 */
internal class CborView private constructor(
    val buffer: ByteArray,
    val start: Int,
    val end: Int,
    /** Tags of this item, outermost first; empty if the item is untagged. */
    val tags: List<ULong>,
    private val headStart: Int,
    private val head: CborRawParser.Head,
) {

    /** Type of the [untagged] item. */
    val type: CborRaw.Type = when (head.majorType) {
        MAJOR_UNSIGNED -> CborRaw.Type.UNSIGNED_INT
        MAJOR_NEGATIVE -> CborRaw.Type.NEGATIVE_INT
        MAJOR_BYTES -> CborRaw.Type.BYTE_STRING
        MAJOR_TEXT -> CborRaw.Type.TEXT_STRING
        MAJOR_ARRAY -> CborRaw.Type.ARRAY
        MAJOR_MAP -> CborRaw.Type.MAP
        else -> when (head.additionalInfo) {
            in 25..27 -> CborRaw.Type.FLOAT
            else -> when (head.argument) {
                20L -> CborRaw.Type.FALSE
                21L -> CborRaw.Type.TRUE
                22L -> CborRaw.Type.NULL
                23L -> CborRaw.Type.UNDEFINED
                else -> CborRaw.Type.SIMPLE
            }
        }
    }

    /** A copy of the item's exact bytes, tag heads included. */
    fun encoded(): ByteArray = buffer.copyOfRange(start, end)

    /** A [CborRaw] holding a copy of exactly this item's bytes. Nothing is parsed again. */
    fun toCborRaw(): CborRaw = CborRaw.owning(at(encoded(), 0, end - start))

    /** This item without the heads of its [tags]; `this` if there are no tags. */
    val untagged: CborView
        get() = if (tags.isEmpty()) this else CborView(buffer, headStart, end, emptyList(), headStart, head)

    val isNull: Boolean get() = type == CborRaw.Type.NULL

    private val contentStart get() = headStart + head.length

    /** `true` if the [untagged] item is an indefinite-length string, array or map. */
    private val indefinite: Boolean get() = head.indefinite

    private fun expect(vararg expected: CborRaw.Type) {
        if (type !in expected)
            throw SerializationException("Expected CBOR ${expected.joinToString(" or ")}, but found $type")
    }

    fun long(): Long {
        expect(CborRaw.Type.UNSIGNED_INT, CborRaw.Type.NEGATIVE_INT)
        // argument is unsigned, so a negative Long means it exceeds Long.MAX_VALUE
        if (head.argument < 0) throw SerializationException("CBOR integer ${diagnosticInteger()} exceeds Long range")
        return if (type == CborRaw.Type.UNSIGNED_INT) head.argument else -1L - head.argument
    }

    fun bytes(): ByteArray {
        expect(CborRaw.Type.BYTE_STRING)
        return content()
    }

    fun text(): String {
        expect(CborRaw.Type.TEXT_STRING)
        return if (indefinite) content().decodeToString() else buffer.decodeToString(contentStart, end)
    }

    /** Content of a byte or text string, the chunks of an indefinite-length one joined. */
    private fun content(): ByteArray {
        if (!indefinite) return buffer.copyOfRange(contentStart, end)
        val chunks = chunks()
        val result = ByteArray(chunks.sumOf { it.end - it.contentStart })
        var position = 0
        for (chunk in chunks) {
            val _ = buffer.copyInto(result, position, chunk.contentStart, chunk.end)
            position += chunk.end - chunk.contentStart
        }
        return result
    }

    /** The chunks of an indefinite-length string, each a definite-length string of the same major type. */
    private fun chunks(): List<CborView> = children(count = -1)

    fun bool(): Boolean {
        expect(CborRaw.Type.FALSE, CborRaw.Type.TRUE)
        return type == CborRaw.Type.TRUE
    }

    fun double(): Double {
        expect(CborRaw.Type.FLOAT)
        return when (head.additionalInfo) {
            25 -> CborRawParser.halfToDouble(head.argument.toInt())
            26 -> Float.fromBits(head.argument.toInt()).toDouble()
            else -> Double.fromBits(head.argument)
        }
    }

    fun items(): List<CborView> {
        expect(CborRaw.Type.ARRAY)
        return children(if (indefinite) -1 else head.argument.toInt())
    }

    fun entries(): List<Pair<CborView, CborView>> {
        expect(CborRaw.Type.MAP)
        return children(if (indefinite) -1 else head.argument.toInt() * 2).chunked(2) { (key, value) -> key to value }
    }

    operator fun get(label: Long): CborView? = entries().firstOrNull { (key, _) ->
        key.tags.isEmpty() && when (key.type) {
            CborRaw.Type.UNSIGNED_INT -> label >= 0 && key.head.argument == label
            CborRaw.Type.NEGATIVE_INT -> label < 0 && key.head.argument == -1L - label
            else -> false
        }
    }?.second

    operator fun get(label: String): CborView? = entries().firstOrNull { (key, _) ->
        key.tags.isEmpty() && key.type == CborRaw.Type.TEXT_STRING && key.text() == label
    }?.second

    /**
     * The [count] nested items (or chunks) following the head, or, if [count] is negative, those up to the break byte
     * of an indefinite-length item.
     */
    private fun children(count: Int): List<CborView> {
        val result = ArrayList<CborView>(count.coerceAtLeast(0))
        var pos = contentStart
        while (if (count < 0) !CborRawParser.isBreak(buffer, pos) else result.size < count) {
            val childEnd = CborRawParser.scan(buffer, pos, end)
            result += at(buffer, pos, childEnd)
            pos = childEnd
        }
        return result
    }

    /** Encoding equality of the two items' exact bytes. */
    fun contentEquals(other: CborView): Boolean {
        if (end - start != other.end - other.start) return false
        for (i in 0 until end - start) if (buffer[start + i] != other.buffer[other.start + i]) return false
        return true
    }

    /** RFC 8949 diagnostic notation, see [CborRaw.toString]. */
    override fun toString(): String = StringBuilder().also { appendDiagnostic(it) }.toString()

    private fun appendDiagnostic(sb: StringBuilder) {
        tags.forEach { sb.append(it).append('(') }
        when (type) {
            CborRaw.Type.UNSIGNED_INT, CborRaw.Type.NEGATIVE_INT -> sb.append(diagnosticInteger())
            CborRaw.Type.BYTE_STRING -> if (indefinite) appendChunks(sb) else {
                sb.append("h'")
                for (i in contentStart until end) {
                    val b = buffer[i].toInt() and 0xFF
                    sb.append(HEX[b ushr 4]).append(HEX[b and 0xF])
                }
                sb.append('\'')
            }

            CborRaw.Type.TEXT_STRING -> if (indefinite) appendChunks(sb) else {
                sb.append('"')
                text().forEach { c ->
                    when {
                        c == '"' -> sb.append("\\\"")
                        c == '\\' -> sb.append("\\\\")
                        c < ' ' -> sb.append("\\u").append(c.code.toString(16).padStart(4, '0'))
                        else -> sb.append(c)
                    }
                }
                sb.append('"')
            }

            CborRaw.Type.ARRAY -> {
                sb.append(if (indefinite) "[_ " else "[")
                items().forEachIndexed { i, item ->
                    if (i > 0) sb.append(", ")
                    item.appendDiagnostic(sb)
                }
                sb.append(']')
            }

            CborRaw.Type.MAP -> {
                sb.append(if (indefinite) "{_ " else "{")
                entries().forEachIndexed { i, (key, value) ->
                    if (i > 0) sb.append(", ")
                    key.appendDiagnostic(sb)
                    sb.append(": ")
                    value.appendDiagnostic(sb)
                }
                sb.append('}')
            }

            CborRaw.Type.FALSE -> sb.append("false")
            CborRaw.Type.TRUE -> sb.append("true")
            CborRaw.Type.NULL -> sb.append("null")
            CborRaw.Type.UNDEFINED -> sb.append("undefined")
            CborRaw.Type.SIMPLE -> sb.append("simple(").append(head.argument).append(')')
            CborRaw.Type.FLOAT -> {
                val value = double()
                val text = when {
                    value.isNaN() -> "NaN"
                    value == Double.POSITIVE_INFINITY -> "Infinity"
                    value == Double.NEGATIVE_INFINITY -> "-Infinity"
                    else -> value.toString().let { if (it.any { c -> c == '.' || c == 'e' || c == 'E' }) it else "$it.0" }
                }
                sb.append(text)
            }
        }
        repeat(tags.size) { sb.append(')') }
    }

    /** The chunks of an indefinite-length string, as `(_ chunk, …)`. */
    private fun appendChunks(sb: StringBuilder) {
        sb.append("(_ ")
        chunks().forEachIndexed { i, chunk ->
            if (i > 0) sb.append(", ")
            chunk.appendDiagnostic(sb)
        }
        sb.append(')')
    }

    private fun diagnosticInteger(): String {
        val argument = head.argument.toULong()
        return if (type == CborRaw.Type.UNSIGNED_INT) argument.toString()
        else if (argument == ULong.MAX_VALUE) "-18446744073709551616"
        else "-${argument + 1u}"
    }

    companion object {
        private const val HEX = "0123456789abcdef"

        /**
         * Validates [bytes] as exactly one well-formed data item and views it **in place**, without a copy. The view
         * reads [bytes] as long as it lives, so use it only for the duration of one decode. See
         * [CborRaw.deserialize] for what is rejected.
         * Maps with duplicate keys count as malformed unless [checkKeys] is `false`, which is only for bytes that
         * Signum produced itself and that hold placeholders (see `StructuredCoseEncoding.splice`).
         * @throws SerializationException if [bytes] is not exactly one complete, well-formed data item
         */
        fun parse(bytes: ByteArray, checkKeys: Boolean = true): CborView {
            val end = CborRawParser.scan(bytes, 0, bytes.size, checkKeys = checkKeys)
            if (end != bytes.size)
                throw SerializationException("Malformed CBOR: ${bytes.size - end} trailing bytes after the data item")
            return at(bytes, 0, end)
        }

        /** A view of the already validated item spanning [start] until [end] (exclusive) in [buffer]. */
        private fun at(buffer: ByteArray, start: Int, end: Int): CborView {
            var pos = start
            var tags: MutableList<ULong>? = null
            var head = CborRawParser.readHead(buffer, pos, end)
            while (head.majorType == MAJOR_TAG) {
                (tags ?: mutableListOf<ULong>().also { tags = it }).add(head.argument.toULong())
                pos += head.length
                head = CborRawParser.readHead(buffer, pos, end)
            }
            return CborView(buffer, start, end, tags ?: emptyList(), pos, head)
        }
    }
}
