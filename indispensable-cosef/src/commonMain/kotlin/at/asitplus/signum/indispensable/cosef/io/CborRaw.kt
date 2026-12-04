package at.asitplus.signum.indispensable.cosef.io

import at.asitplus.signum.indispensable.cosef.io.CborRawParser.MAJOR_ARRAY
import at.asitplus.signum.indispensable.cosef.io.CborRawParser.MAJOR_BYTES
import at.asitplus.signum.indispensable.cosef.io.CborRawParser.MAJOR_MAP
import at.asitplus.signum.indispensable.cosef.io.CborRawParser.MAJOR_NEGATIVE
import at.asitplus.signum.indispensable.cosef.io.CborRawParser.MAJOR_SIMPLE
import at.asitplus.signum.indispensable.cosef.io.CborRawParser.MAJOR_TAG
import at.asitplus.signum.indispensable.cosef.io.CborRawParser.MAJOR_TEXT
import at.asitplus.signum.indispensable.cosef.io.CborRawParser.MAJOR_UNSIGNED
import kotlinx.serialization.DeserializationStrategy
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * Immutable, byte-exact view of exactly one well-formed CBOR data item
 * ([RFC 8949](https://www.rfc-editor.org/rfc/rfc8949.html)), including its tags.
 *
 * Use it for CBOR content whose structure is not known in advance, or whose exact encoding matters (e.g. payloads
 * that are authenticated as received): [encoded] always returns the bytes as they were received, also for
 * non-preferred (non-shortest) encodings, and re-encoding never takes place.
 *
 * The complete item is validated when it is created (see [deserialize]), so no accessor encounters malformed data
 * later on. Nested items ([items], [entries], [get], [untagged]) are views into the same buffer; bytes are only
 * copied when [encoded], [bytes] or [text] are called.
 *
 * Accessors such as [long], [bytes] or [items] operate on the [untagged] item and throw a [SerializationException]
 * if the [type] does not match.
 *
 * There is intentionally no generic encoder: build typed values with kotlinx.serialization instead, or use the
 * bytes of a received item verbatim. Embed a [CborRaw] in a `@Serializable` class as a byte string
 * (`bstr .cbor`) by using [ByteStringSerializer].
 *
 * [equals] and [hashCode] compare the [encoded] bytes, i.e. two encodings of the same value (e.g. `0x01` and
 * `0x1801`) are *not* equal.
 */
class CborRaw private constructor(
    private val buffer: ByteArray,
    private val start: Int,
    private val end: Int,
    /** Tags of this item, outermost first; empty if the item is untagged. */
    val tags: List<ULong>,
    private val headStart: Int,
    private val head: CborRawParser.Head,
) {

    /** CBOR data item types (of the [untagged] item), as defined by its major type and simple value. */
    enum class Type {
        UNSIGNED_INT, NEGATIVE_INT, BYTE_STRING, TEXT_STRING, ARRAY, MAP,
        FALSE, TRUE, NULL, UNDEFINED,

        /** Any simple value other than `false`, `true`, `null` and `undefined`. */
        SIMPLE,

        /** Half-, single- or double-precision floating point number. */
        FLOAT
    }

    /** Type of the [untagged] item. */
    val type: Type = when (head.majorType) {
        MAJOR_UNSIGNED -> Type.UNSIGNED_INT
        MAJOR_NEGATIVE -> Type.NEGATIVE_INT
        MAJOR_BYTES -> Type.BYTE_STRING
        MAJOR_TEXT -> Type.TEXT_STRING
        MAJOR_ARRAY -> Type.ARRAY
        MAJOR_MAP -> Type.MAP
        else -> when (head.additionalInfo) {
            in 25..27 -> Type.FLOAT
            else -> when (head.argument) {
                20L -> Type.FALSE
                21L -> Type.TRUE
                22L -> Type.NULL
                23L -> Type.UNDEFINED
                else -> Type.SIMPLE
            }
        }
    }

    /** Exact bytes of this item, including the heads of its [tags]. Returns a new copy on each access. */
    val encoded: ByteArray get() = buffer.copyOfRange(start, end)

    /** This item without the heads of its [tags]; `this` if there are no tags. */
    val untagged: CborRaw
        get() = if (tags.isEmpty()) this else CborRaw(buffer, headStart, end, emptyList(), headStart, head)

    /** `true` if the [untagged] item is `null` (simple value 22). */
    val isNull: Boolean get() = type == Type.NULL

    private val contentStart get() = headStart + head.length

    private fun expect(vararg expected: Type) {
        if (type !in expected)
            throw SerializationException("Expected CBOR ${expected.joinToString(" or ")}, but found $type")
    }

    /**
     * Value of an [Type.UNSIGNED_INT] or [Type.NEGATIVE_INT].
     * @throws SerializationException on type mismatch or if the value does not fit into a [Long]
     */
    fun long(): Long {
        expect(Type.UNSIGNED_INT, Type.NEGATIVE_INT)
        // argument is unsigned, so a negative Long means it exceeds Long.MAX_VALUE
        if (head.argument < 0) throw SerializationException("CBOR integer ${diagnosticInteger()} exceeds Long range")
        return if (type == Type.UNSIGNED_INT) head.argument else -1L - head.argument
    }

    internal fun unsignedLong(): ULong {
        expect(Type.UNSIGNED_INT)
        return head.argument.toULong()
    }

    /**
     * Content of a [Type.BYTE_STRING] (a new copy on each call).
     * @throws SerializationException on type mismatch
     */
    fun bytes(): ByteArray {
        expect(Type.BYTE_STRING)
        return buffer.copyOfRange(contentStart, end)
    }

    /**
     * Content of a [Type.TEXT_STRING].
     * @throws SerializationException on type mismatch
     */
    fun text(): String {
        expect(Type.TEXT_STRING)
        return buffer.decodeToString(contentStart, end)
    }

    /**
     * Value of a [Type.FALSE] or [Type.TRUE].
     * @throws SerializationException on type mismatch
     */
    fun bool(): Boolean {
        expect(Type.FALSE, Type.TRUE)
        return type == Type.TRUE
    }

    /**
     * Value of a [Type.FLOAT], be it half-, single- or double-precision. Integers are not converted.
     * @throws SerializationException on type mismatch
     */
    fun double(): Double {
        expect(Type.FLOAT)
        return when (head.additionalInfo) {
            25 -> CborRawParser.halfToDouble(head.argument.toInt())
            26 -> Float.fromBits(head.argument.toInt()).toDouble()
            else -> Double.fromBits(head.argument)
        }
    }

    /**
     * Items of an [Type.ARRAY], in order.
     * @throws SerializationException on type mismatch
     */
    fun items(): List<CborRaw> {
        expect(Type.ARRAY)
        return children(head.argument.toInt())
    }

    /**
     * Key/value pairs of a [Type.MAP], in encoded order, including duplicate keys.
     * @throws SerializationException on type mismatch
     */
    fun entries(): List<Pair<CborRaw, CborRaw>> {
        expect(Type.MAP)
        return children(head.argument.toInt() * 2).chunked(2) { (key, value) -> key to value }
    }

    /**
     * Value of the first entry of a [Type.MAP] whose untagged integer key equals [label], or `null` if there is
     * none. Tagged keys never match.
     * @throws SerializationException on type mismatch
     */
    operator fun get(label: Long): CborRaw? = entries().firstOrNull { (key, _) ->
        key.tags.isEmpty() && when (key.type) {
            Type.UNSIGNED_INT -> label >= 0 && key.head.argument == label
            Type.NEGATIVE_INT -> label < 0 && key.head.argument == -1L - label
            else -> false
        }
    }?.second

    /**
     * Value of the first entry of a [Type.MAP] whose untagged text key equals [label], or `null` if there is none.
     * Tagged keys never match.
     * @throws SerializationException on type mismatch
     */
    operator fun get(label: String): CborRaw? = entries().firstOrNull { (key, _) ->
        key.tags.isEmpty() && key.type == Type.TEXT_STRING && key.text() == label
    }?.second

    /**
     * Parses the content of an embedded CBOR data item, i.e. a [Type.BYTE_STRING] tagged with exactly tag 24
     * ([RFC 8949, Section 3.4.5.1](https://www.rfc-editor.org/rfc/rfc8949.html#name-encoded-cbor-data-item)).
     * @throws SerializationException if this is not an embedded data item, or its content is not exactly one
     * well-formed data item
     */
    fun unwrapEmbedded(): CborRaw {
        if (tags != listOf(24uL) || type != Type.BYTE_STRING)
            throw SerializationException("Expected a byte string tagged with 24, but found tags $tags on $type")
        return deserialize(bytes())
    }

    /**
     * Decodes [encoded] (including its tags) with [coseCompliantSerializer].
     * @throws SerializationException if decoding fails
     */
    fun <T> decodeAs(deserializer: DeserializationStrategy<T>): T =
        coseCompliantSerializer.decodeFromByteArray(deserializer, buffer.copyOfRange(start, end))

    private fun children(count: Int): List<CborRaw> {
        val result = ArrayList<CborRaw>(count)
        var pos = contentStart
        repeat(count) {
            val childEnd = CborRawParser.scan(buffer, pos, end)
            result += at(buffer, pos, childEnd)
            pos = childEnd
        }
        return result
    }

    /** Encoding equality: compares the exact [encoded] bytes, not the semantic value. */
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is CborRaw) return false
        if (end - start != other.end - other.start) return false
        for (i in 0 until end - start) if (buffer[start + i] != other.buffer[other.start + i]) return false
        return true
    }

    override fun hashCode(): Int {
        var result = 1
        for (i in start until end) result = 31 * result + buffer[i]
        return result
    }

    /** RFC 8949 diagnostic notation, e.g. `24(h'a10126')` or `{1: -7, "x": [1.5, true]}`. */
    override fun toString(): String = StringBuilder().also { appendDiagnostic(it) }.toString()

    private fun appendDiagnostic(sb: StringBuilder) {
        tags.forEach { sb.append(it).append('(') }
        when (type) {
            Type.UNSIGNED_INT, Type.NEGATIVE_INT -> sb.append(diagnosticInteger())
            Type.BYTE_STRING -> {
                sb.append("h'")
                for (i in contentStart until end) {
                    val b = buffer[i].toInt() and 0xFF
                    sb.append(HEX[b ushr 4]).append(HEX[b and 0xF])
                }
                sb.append('\'')
            }

            Type.TEXT_STRING -> {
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

            Type.ARRAY -> {
                sb.append('[')
                items().forEachIndexed { i, item ->
                    if (i > 0) sb.append(", ")
                    item.appendDiagnostic(sb)
                }
                sb.append(']')
            }

            Type.MAP -> {
                sb.append('{')
                entries().forEachIndexed { i, (key, value) ->
                    if (i > 0) sb.append(", ")
                    key.appendDiagnostic(sb)
                    sb.append(": ")
                    value.appendDiagnostic(sb)
                }
                sb.append('}')
            }

            Type.FALSE -> sb.append("false")
            Type.TRUE -> sb.append("true")
            Type.NULL -> sb.append("null")
            Type.UNDEFINED -> sb.append("undefined")
            Type.SIMPLE -> sb.append("simple(").append(head.argument).append(')')
            Type.FLOAT -> {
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

    private fun diagnosticInteger(): String {
        val argument = head.argument.toULong()
        return if (type == Type.UNSIGNED_INT) argument.toString()
        else if (argument == ULong.MAX_VALUE) "-18446744073709551616"
        else "-${argument + 1u}"
    }

    companion object {
        private const val HEX = "0123456789abcdef"

        /**
         * Parses [it] as exactly one well-formed CBOR data item (a copy of [it] is retained).
         *
         * Non-preferred (non-shortest) encodings are accepted and retained as they are.
         *
         * @throws SerializationException if [it] is not exactly one complete, well-formed data item (trailing bytes,
         * truncated input, indefinite lengths, reserved additional information, two-byte simple values below 32,
         * invalid UTF-8 in text strings, or nesting deeper than 256 levels)
         */
        @Throws(SerializationException::class)
        fun deserialize(it: ByteArray): CborRaw {
            val buffer = it.copyOf()
            val end = CborRawParser.scan(buffer, 0, buffer.size)
            if (end != buffer.size)
                throw SerializationException("Malformed CBOR: ${buffer.size - end} trailing bytes after the data item")
            return at(buffer, 0, end)
        }

        /** Creates a view of the already validated item spanning [start] until [end] (exclusive) in [buffer]. */
        private fun at(buffer: ByteArray, start: Int, end: Int): CborRaw {
            var pos = start
            var tags: MutableList<ULong>? = null
            var head = CborRawParser.readHead(buffer, pos, end)
            while (head.majorType == MAJOR_TAG) {
                (tags ?: mutableListOf<ULong>().also { tags = it }).add(head.argument.toULong())
                pos += head.length
                head = CborRawParser.readHead(buffer, pos, end)
            }
            return CborRaw(buffer, start, end, tags ?: emptyList(), pos, head)
        }
    }

    /**
     * Serializes a [CborRaw] as a byte string containing its [encoded] bytes, i.e. as `bstr .cbor any`
     * ([RFC 8610, Section 3.8.4](https://www.rfc-editor.org/rfc/rfc8610.html#section-3.8.4)), and parses the
     * content of such a byte string with [CborRaw.deserialize] on deserialization.
     *
     * The content is written verbatim (no tag 24 is added), and its tags are retained.
     */
    object ByteStringSerializer : KSerializer<CborRaw> {
        @OptIn(ExperimentalSerializationApi::class)
        override val descriptor: SerialDescriptor =
            SerialDescriptor("at.asitplus.signum.indispensable.cosef.io.CborRaw.ByteString", ByteArraySerializer().descriptor)

        override fun serialize(encoder: Encoder, value: CborRaw) =
            encoder.encodeSerializableValue(ByteArraySerializer(), value.encoded)

        override fun deserialize(decoder: Decoder): CborRaw =
            CborRaw.deserialize(decoder.decodeSerializableValue(ByteArraySerializer()))
    }
}
