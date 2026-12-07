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
 * non-preferred (non-shortest) encodings and indefinite lengths, and re-encoding never takes place.
 *
 * Indefinite-length byte strings, text strings, arrays and maps (RFC 8949, Section 3.2) are accepted: [items] and
 * [entries] return their items as received, and [bytes] and [text] join the chunks of a string. Signum itself never
 * writes indefinite lengths.
 *
 * The complete item is validated when it is created (see [deserialize]), so no accessor encounters malformed data
 * later on. Nested items ([items], [entries], [get], [untagged]) are views into the same buffer; bytes are only
 * copied when [encoded], [bytes] or [text] are called.
 *
 * Accessors such as [long], [bytes] or [items] operate on the [untagged] item and throw a [SerializationException]
 * if the [type] does not match.
 *
 * There is intentionally no generic encoder: build typed values with kotlinx.serialization instead, or use the
 * bytes of a received item verbatim. The only ways to build a new item wrap an existing one unchanged: [tagged] puts a
 * tag in front of it, and [embedded] wraps it as an encoded CBOR data item (tag 24). Embed a [CborRaw] in a
 * `@Serializable` class with [InlineSerializer], as the data item itself, or with [ByteStringSerializer], as a byte
 * string (`bstr .cbor`).
 *
 * [equals] and [hashCode] compare the [encoded] bytes, i.e. two encodings of the same value (e.g. `0x01` and
 * `0x1801`, or a definite-length and an indefinite-length encoding of the same string, array or map) are *not* equal.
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

    /**
     * Offset of this item's first byte (the head of its outermost tag, if any) in the buffer it was parsed from. For an
     * item obtained from [deserialize] (directly or as a nested view), this is the offset in the parsed input.
     */
    internal val startOffset: Int get() = start

    /** Offset just past this item's last byte in the buffer it was parsed from (see [startOffset]). */
    internal val endOffset: Int get() = end

    /** This item without the heads of its [tags]; `this` if there are no tags. [tagged] adds a tag. */
    val untagged: CborRaw
        get() = if (tags.isEmpty()) this else CborRaw(buffer, headStart, end, emptyList(), headStart, head)

    /**
     * This item with [tag] in front of it, as the new outermost tag
     * ([RFC 8949, Section 3.4](https://www.rfc-editor.org/rfc/rfc8949.html#section-3.4)): the tag head in its preferred
     * (shortest) encoding, followed by [encoded], unchanged. The result's [tags] are [tag] followed by this item's
     * [tags], and its [untagged] item is this item's [untagged] item.
     *
     * kotlinx.serialization can tag a property (`@ValueTags`) or a class you own (`@ObjectTags`), but not a value at
     * the top level. This closes that gap, for example for a `COSE_Sign1` that must be published tagged with 18
     * (RFC 9052, Section 2): `CborRaw.deserialize(sign1.encodeToByteArray()).tagged(18u).encoded`.
     *
     * It always adds a tag, even if this item already carries [tag]; check [tags] first if the item may have been
     * received tagged. For tag 24 around a byte string holding an encoded item, use [embedded] instead.
     *
     * @throws SerializationException if the result nests deeper than [deserialize] accepts (256 levels of arrays,
     * maps and tags)
     */
    @Throws(SerializationException::class)
    fun tagged(tag: ULong): CborRaw = deserialize(CborWriter.head(MAJOR_TAG, tag) + encoded)

    /** `true` if the [untagged] item is `null` (simple value 22). */
    val isNull: Boolean get() = type == Type.NULL

    private val contentStart get() = headStart + head.length

    /** `true` if the [untagged] item is an indefinite-length string, array or map. */
    private val indefinite: Boolean get() = head.indefinite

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

    /**
     * Content of a [Type.BYTE_STRING] (a new copy on each call). The chunks of an indefinite-length byte string are
     * joined.
     * @throws SerializationException on type mismatch
     */
    fun bytes(): ByteArray {
        expect(Type.BYTE_STRING)
        return content()
    }

    /**
     * Content of a [Type.TEXT_STRING]. The chunks of an indefinite-length text string are joined.
     * @throws SerializationException on type mismatch
     */
    fun text(): String {
        expect(Type.TEXT_STRING)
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
    private fun chunks(): List<CborRaw> = children(count = -1)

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
        return children(if (indefinite) -1 else head.argument.toInt())
    }

    /**
     * Key/value pairs of a [Type.MAP], in encoded order, including duplicate keys.
     * @throws SerializationException on type mismatch
     */
    fun entries(): List<Pair<CborRaw, CborRaw>> {
        expect(Type.MAP)
        return children(if (indefinite) -1 else head.argument.toInt() * 2).chunked(2) { (key, value) -> key to value }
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
     * ([RFC 8949, Section 3.4.5.1](https://www.rfc-editor.org/rfc/rfc8949.html#name-encoded-cbor-data-item)). The
     * reverse of [embedded]: `item.embedded().unwrapEmbedded()` equals `item`.
     * @throws SerializationException if this is not an embedded data item, or its content is not exactly one
     * well-formed data item
     */
    fun unwrapEmbedded(): CborRaw {
        if (tags != listOf(24uL) || type != Type.BYTE_STRING)
            throw SerializationException("Expected a byte string tagged with 24, but found tags $tags on $type")
        return deserialize(bytes())
    }

    /**
     * This item as an embedded CBOR data item, `24(<< item >>)`
     * ([RFC 8949, Section 3.4.5.1](https://www.rfc-editor.org/rfc/rfc8949.html#name-encoded-cbor-data-item)): a
     * byte string holding [encoded], unchanged, tags included, tagged with 24. Both heads use their preferred
     * (shortest) encoding. The reverse of [unwrapEmbedded]: `item.embedded().unwrapEmbedded()` equals `item`.
     *
     * ISO/IEC 18013-5 builds the structures it signs, MACs and hashes this way (`DeviceAuthenticationBytes`,
     * `SessionTranscriptBytes`, `IssuerSignedItemBytes`, …): encode the structure with [coseCompliantSerializer],
     * then `CborRaw.deserialize(encoded).embedded().encoded`.
     *
     * This is [tagged] with tag 24, applied to a byte string around this item rather than to the item itself.
     */
    fun embedded(): CborRaw = deserialize(CborWriter.head(MAJOR_TAG, 24uL) + CborWriter.byteString(encoded))

    /**
     * Decodes [encoded] (including its tags) with [coseCompliantSerializer].
     * @throws SerializationException if decoding fails
     */
    fun <T> decodeAs(deserializer: DeserializationStrategy<T>): T =
        coseCompliantSerializer.decodeFromByteArray(deserializer, buffer.copyOfRange(start, end))

    /**
     * The [count] nested items (or chunks) following the head, or, if [count] is negative, those up to the break byte
     * of an indefinite-length item.
     */
    private fun children(count: Int): List<CborRaw> {
        val result = ArrayList<CborRaw>(count.coerceAtLeast(0))
        var pos = contentStart
        while (if (count < 0) !CborRawParser.isBreak(buffer, pos) else result.size < count) {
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

    /**
     * RFC 8949 diagnostic notation, e.g. `24(h'a10126')` or `{1: -7, "x": [1.5, true]}`. Indefinite-length items are
     * shown as `[_ …]`, `{_ …}` and, for the chunks of a string, `(_ …)` (RFC 8949, Section 8.1).
     */
    override fun toString(): String = StringBuilder().also { appendDiagnostic(it) }.toString()

    private fun appendDiagnostic(sb: StringBuilder) {
        tags.forEach { sb.append(it).append('(') }
        when (type) {
            Type.UNSIGNED_INT, Type.NEGATIVE_INT -> sb.append(diagnosticInteger())
            Type.BYTE_STRING -> if (indefinite) appendChunks(sb) else {
                sb.append("h'")
                for (i in contentStart until end) {
                    val b = buffer[i].toInt() and 0xFF
                    sb.append(HEX[b ushr 4]).append(HEX[b and 0xF])
                }
                sb.append('\'')
            }

            Type.TEXT_STRING -> if (indefinite) appendChunks(sb) else {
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
                sb.append(if (indefinite) "[_ " else "[")
                items().forEachIndexed { i, item ->
                    if (i > 0) sb.append(", ")
                    item.appendDiagnostic(sb)
                }
                sb.append(']')
            }

            Type.MAP -> {
                sb.append(if (indefinite) "{_ " else "{")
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
        return if (type == Type.UNSIGNED_INT) argument.toString()
        else if (argument == ULong.MAX_VALUE) "-18446744073709551616"
        else "-${argument + 1u}"
    }

    companion object {
        private const val HEX = "0123456789abcdef"

        /**
         * Parses [it] as exactly one well-formed CBOR data item (a copy of [it] is retained).
         *
         * Non-preferred (non-shortest) encodings and indefinite lengths (RFC 8949, Section 3.2) are accepted and
         * retained as they are.
         *
         * @throws SerializationException if [it] is not exactly one complete, well-formed data item (trailing bytes,
         * truncated input, a break byte that terminates no indefinite-length item, an indefinite-length item without
         * its break byte, an indefinite-length map with an odd number of items, a chunk of an indefinite-length string
         * that is not an untagged definite-length string of the same major type, reserved additional information,
         * two-byte simple values below 32, invalid UTF-8 in a text string or chunk, or nesting deeper than 256 levels)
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

    /**
     * Serializes a [CborRaw] as the data item itself, in place. Use it for a `CborRaw` property of your own
     * `@Serializable` class (`@Serializable(with = CborRaw.InlineSerializer::class)`), or in your own serializers.
     *
     * Under [coseCompliantSerializer], the value is byte-exact, tags and non-preferred encodings included, at any
     * depth: decoding takes the item's slice of the input, and encoding writes the value's [encoded] bytes.
     *
     * **It works under [coseCompliantSerializer] only**; [StructuredCose] explains why. [ByteStringSerializer] embeds
     * a [CborRaw] in a byte string instead, which every format can carry.
     */
    object InlineSerializer : KSerializer<CborRaw> {
        override val descriptor: SerialDescriptor get() = cborRawInlineDescriptor

        // StructuredCose's encoder writes a stand-in, which the splice replaces with the value's exact bytes.
        override fun serialize(encoder: Encoder, value: CborRaw) {
            if (encoder !is StructuredCoseEncoder) throw needsStructuredCose()
            encoder.encodeRaw(value)
        }

        // Takes the slice, then lets kotlinx consume the item, so that its read position stays in step with the slices.
        override fun deserialize(decoder: Decoder): CborRaw {
            if (decoder !is StructuredCoseDecoder) throw needsStructuredCose()
            val raw = decoder.currentRaw
            decoder.decodeSerializableValue(CborRawSkipSerializer)
            return raw
        }
    }
}
