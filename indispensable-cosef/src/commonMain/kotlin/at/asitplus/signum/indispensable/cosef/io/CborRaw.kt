package at.asitplus.signum.indispensable.cosef.io

import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.cosef.io.CborRawParser.MAJOR_TAG
import kotlinx.serialization.DeserializationStrategy
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * Immutable, byte-exact copy of exactly one well-formed CBOR data item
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
 * later on. Accessors such as [long], [bytes] or [items] operate on the [untagged] item and throw a
 * [SerializationException] if the [type] does not match.
 *
 * **Memory:** a `CborRaw` holds a copy of exactly its own bytes, and nothing else. [deserialize] copies its input
 * once; [items], [entries], [get], [untagged] and [unwrapEmbedded] return values with copies of their own bytes; and no
 * `CborRaw` keeps a reference to an array you passed in, or to a larger structure it was decoded from. So keeping a
 * small `CborRaw` never keeps a large input alive. The price is that walking a structure by hand copies each level.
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
    /** The parser over this item's own bytes: a view spanning the whole array, which nothing else references. */
    internal val view: CborView,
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

    /** Tags of this item, outermost first; empty if the item is untagged. */
    val tags: List<ULong> get() = view.tags

    /** Type of the [untagged] item. */
    val type: Type get() = view.type

    /** Exact bytes of this item, including the heads of its [tags]. Returns a new copy on each access. */
    val encoded: ByteArray get() = view.buffer.copyOf()

    /** This item without the heads of its [tags], as a copy of those bytes; `this` if there are no tags. [tagged] adds a tag. */
    val untagged: CborRaw
        get() = if (tags.isEmpty()) this else view.untagged.toCborRaw()

    /**
     * This item with [tag] in front of it, as the new outermost tag
     * ([RFC 8949, Section 3.4](https://www.rfc-editor.org/rfc/rfc8949.html#section-3.4)): the tag head in its preferred
     * (shortest) encoding, followed by [encoded], unchanged. The result's [tags] are [tag] followed by this item's
     * [tags], and its [untagged] item is this item's [untagged] item.
     *
     * kotlinx.serialization can tag a property (`@ValueTags`) or a class you own (`@ObjectTags`), but not a value at
     * the top level. This closes that gap, for example for a CWT that must be published with tag 61
     * (RFC 8392, Section 6): `CborRaw.deserialize(sign1.encodeToByteArray(tagged = true)).tagged(61u)`. For the tag of
     * a COSE message itself, use `encodeToByteArray(tagged = true)`.
     *
     * It always adds a tag, even if this item already carries [tag]; check [tags] first. For tag 24 around a byte
     * string holding an encoded item, use [embedded] instead.
     *
     * @throws SerializationException if the result nests deeper than [deserialize] accepts (256 levels of arrays,
     * maps and tags)
     */
    @Throws(SerializationException::class)
    fun tagged(tag: ULong): CborRaw = wrapFresh(CborWriter.head(MAJOR_TAG, tag) + view.buffer)

    /** `true` if the [untagged] item is `null` (simple value 22). */
    val isNull: Boolean get() = view.isNull

    /**
     * Value of an [Type.UNSIGNED_INT] or [Type.NEGATIVE_INT].
     * @throws SerializationException on type mismatch or if the value does not fit into a [Long]
     */
    fun long(): Long = view.long()

    /**
     * Content of a [Type.BYTE_STRING] (a new copy on each call). The chunks of an indefinite-length byte string are
     * joined.
     * @throws SerializationException on type mismatch
     */
    fun bytes(): ByteArray = view.bytes()

    /**
     * Content of a [Type.TEXT_STRING]. The chunks of an indefinite-length text string are joined.
     * @throws SerializationException on type mismatch
     */
    fun text(): String = view.text()

    /**
     * Value of a [Type.FALSE] or [Type.TRUE].
     * @throws SerializationException on type mismatch
     */
    fun bool(): Boolean = view.bool()

    /**
     * Value of a [Type.FLOAT], be it half-, single- or double-precision. Integers are not converted.
     * @throws SerializationException on type mismatch
     */
    fun double(): Double = view.double()

    /**
     * Items of an [Type.ARRAY], in order, each with a copy of its own bytes.
     * @throws SerializationException on type mismatch
     */
    fun items(): List<CborRaw> = view.items().map { it.toCborRaw() }

    /**
     * Key/value pairs of a [Type.MAP], in encoded order, each with a copy of its own bytes. The keys are distinct,
     * since decoding rejects a map with a key twice (RFC 8949 Section 5.6).
     * @throws SerializationException on type mismatch
     */
    fun entries(): List<Pair<CborRaw, CborRaw>> = view.entries().map { (key, value) -> key.toCborRaw() to value.toCborRaw() }

    /**
     * Value of the first entry of a [Type.MAP] whose untagged integer key equals [label], or `null` if there is
     * none. Tagged keys never match.
     * @throws SerializationException on type mismatch
     */
    operator fun get(label: Long): CborRaw? = view[label]?.toCborRaw()

    /**
     * Value of the first entry of a [Type.MAP] whose untagged text key equals [label], or `null` if there is none.
     * Tagged keys never match.
     * @throws SerializationException on type mismatch
     */
    operator fun get(label: String): CborRaw? = view[label]?.toCborRaw()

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
        return wrapFresh(bytes())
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
    fun embedded(): CborRaw = wrapFresh(CborWriter.head(MAJOR_TAG, 24uL) + CborWriter.byteString(view.buffer))

    /**
     * Decodes [encoded] (including its tags) with [coseCompliantSerializer].
     * @throws SerializationException if decoding fails
     */
    fun <T> decodeAs(deserializer: DeserializationStrategy<T>): T =
        @OptIn(SignumInternals::class) structuredCose.decodeFromView(deserializer, view)

    /** Encoding equality: compares the exact [encoded] bytes, not the semantic value. */
    override fun equals(other: Any?): Boolean =
        this === other || (other is CborRaw && view.buffer.contentEquals(other.view.buffer))

    override fun hashCode(): Int = view.buffer.contentHashCode()

    /**
     * RFC 8949 diagnostic notation, e.g. `24(h'a10126')` or `{1: -7, "x": [1.5, true]}`. Indefinite-length items are
     * shown as `[_ …]`, `{_ …}` and, for the chunks of a string, `(_ …)` (RFC 8949, Section 8.1).
     */
    override fun toString(): String = view.toString()

    companion object {
        /**
         * Parses [it] as exactly one well-formed CBOR data item. The result holds a copy of [it], so changing [it]
         * afterwards changes nothing.
         *
         * Non-preferred (non-shortest) encodings and indefinite lengths (RFC 8949, Section 3.2) are accepted and
         * retained as they are.
         *
         * @throws SerializationException if [it] is not exactly one complete, well-formed data item (trailing bytes,
         * truncated input, a break byte that terminates no indefinite-length item, an indefinite-length item without
         * its break byte, an indefinite-length map with an odd number of items, a chunk of an indefinite-length string
         * that is not an untagged definite-length string of the same major type, reserved additional information,
         * two-byte simple values below 32, invalid UTF-8 in a text string or chunk, nesting deeper than 256 levels, or
         * a map with two keys of equal value at any depth, RFC 8949 Section 5.6)
         */
        @Throws(SerializationException::class)
        fun deserialize(it: ByteArray): CborRaw = wrapFresh(it.copyOf())

        /**
         * Parses [bytes], an array Signum has just created and hands over, **without a copy**. Never pass an array
         * that anybody else references.
         */
        internal fun wrapFresh(bytes: ByteArray): CborRaw = CborRaw(CborView.parse(bytes))

        /** Wraps [view], which must span the whole of a fresh array that nobody else references, see [CborView.toCborRaw]. */
        internal fun owning(view: CborView): CborRaw = CborRaw(view)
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

        // kotlinx hands over a fresh array, so there is nothing to copy defensively.
        override fun deserialize(decoder: Decoder): CborRaw =
            wrapFresh(decoder.decodeSerializableValue(ByteArraySerializer()))
    }

    /**
     * Serializes a [CborRaw] as the data item itself, in place. Use it for a `CborRaw` property of your own
     * `@Serializable` class (`@Serializable(with = CborRaw.InlineSerializer::class)`), or in your own serializers.
     *
     * Under [coseCompliantSerializer], the value is byte-exact, tags and non-preferred encodings included, at any
     * depth: decoding takes a copy of the item's slice of the input (never a reference to the input), and encoding
     * writes the value's [encoded] bytes.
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

        override fun deserialize(decoder: Decoder): CborRaw = decoder.decodeCurrentView().toCborRaw()
    }
}

/**
 * Parses the content of this item if it is an embedded CBOR data item, i.e. a [CborRaw.Type.BYTE_STRING] tagged with
 * exactly tag 24 ([RFC 8949, Section 3.4.5.1](https://www.rfc-editor.org/rfc/rfc8949.html#name-encoded-cbor-data-item)),
 * and returns `null` for any other item. Use it where a value may arrive embedded or as it is:
 * `item.unwrapEmbeddedOrNull() ?: item`.
 *
 * Only the shape decides: an item that is a tag-24 byte string, but whose content is not exactly one well-formed data
 * item, is malformed rather than "not embedded", and throws like [CborRaw.unwrapEmbedded].
 * @throws SerializationException if this is an embedded data item, but its content is not exactly one well-formed
 * data item
 */
fun CborRaw.unwrapEmbeddedOrNull(): CborRaw? =
    if (tags == listOf(24uL) && type == CborRaw.Type.BYTE_STRING) unwrapEmbedded() else null
