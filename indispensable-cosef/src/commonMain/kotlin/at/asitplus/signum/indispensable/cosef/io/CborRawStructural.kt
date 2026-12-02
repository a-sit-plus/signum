@file:OptIn(ExperimentalSerializationApi::class, SealedSerializationApi::class)

package at.asitplus.signum.indispensable.cosef.io

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SealedSerializationApi
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.cbor.ByteString
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.descriptors.SerialKind
import kotlinx.serialization.descriptors.StructureKind
import kotlinx.serialization.encoding.CompositeDecoder
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/** Writes CBOR heads and containers with preferred (shortest) definite-length encodings. */
internal object CborWriter {
    const val MAJOR_UNSIGNED = 0
    const val MAJOR_NEGATIVE = 1
    const val MAJOR_BYTE_STRING = 2
    const val MAJOR_TEXT_STRING = 3
    const val MAJOR_ARRAY = 4
    const val MAJOR_MAP = 5

    fun head(majorType: Int, argument: ULong): ByteArray {
        val mt = majorType shl 5
        return when {
            argument < 24uL -> byteArrayOf((mt or argument.toInt()).toByte())
            argument <= 0xFFuL -> byteArrayOf((mt or 24).toByte(), argument.toByte())
            argument <= 0xFFFFuL -> byteArrayOf((mt or 25).toByte(), (argument shr 8).toByte(), argument.toByte())
            argument <= 0xFFFFFFFFuL -> byteArrayOf((mt or 26).toByte()) + ByteArray(4) { (argument shr (24 - 8 * it)).toByte() }
            else -> byteArrayOf((mt or 27).toByte()) + ByteArray(8) { (argument shr (56 - 8 * it)).toByte() }
        }
    }

    fun byteString(value: ByteArray): ByteArray = head(MAJOR_BYTE_STRING, value.size.toULong()) + value

    fun textString(value: String): ByteArray = value.encodeToByteArray().let { head(MAJOR_TEXT_STRING, it.size.toULong()) + it }

    fun array(items: List<ByteArray>): ByteArray = concat(head(MAJOR_ARRAY, items.size.toULong()), items)

    /** A map from already encoded keys and values, in the given order. */
    fun map(entries: List<Pair<ByteArray, ByteArray>>): ByteArray =
        concat(head(MAJOR_MAP, entries.size.toULong()), entries.flatMap { listOf(it.first, it.second) })

    private fun concat(head: ByteArray, parts: List<ByteArray>): ByteArray {
        val result = ByteArray(head.size + parts.sumOf { it.size })
        head.copyInto(result)
        var position = head.size
        for (part in parts) {
            part.copyInto(result, position)
            position += part.size
        }
        return result
    }
}

/**
 * Bridges [CborRaw] into kotlinx-serialization for values embedded inline in other serializable classes.
 *
 * kotlinx-serialization-cbor cannot hand out or write the bytes of an inline data item, so this serializer rebuilds the
 * item structurally. It reads text directly and uses the initial byte from the CBOR decoder's text type-mismatch
 * diagnostic to dispatch other items without consuming them. The diagnostic distinguishes the two integer major
 * types, whose values otherwise overlap when read as [Long].
 *
 * Tags are lost (the CBOR decoder consumes them before the type check), and the result uses preferred encodings.
 * Unsigned integers support the full CBOR range. Negative integers must fit in a [Long] to be written inline.
 * Simple values other than `false`, `true` and `null` are rejected.
 *
 * This is the only place where cosef probes types inside a live decoder. Top-level parsing goes through
 * [CborRaw.deserialize] and is byte-exact.
 */
internal object CborRawStructuralSerializer : KSerializer<CborRaw> {
    override val descriptor: SerialDescriptor = AnyItemDescriptor("at.asitplus.signum.indispensable.cosef.io.CborRaw.Structural", StructureKind.MAP)

    override fun serialize(encoder: Encoder, value: CborRaw) = writeItem(encoder, value)

    override fun deserialize(decoder: Decoder): CborRaw = CborRaw.deserialize(readItem(decoder))

    private val mapDescriptor = AnyItemDescriptor("at.asitplus.signum.indispensable.cosef.io.CborRaw.Map", StructureKind.MAP)
    private val listDescriptor = AnyItemDescriptor("at.asitplus.signum.indispensable.cosef.io.CborRaw.Array", StructureKind.LIST)

    private class EncodedItem(val bytes: ByteArray)

    private object EncodedItemSerializer : KSerializer<EncodedItem> {
        override val descriptor: SerialDescriptor = CborRawStructuralSerializer.descriptor
        override fun serialize(encoder: Encoder, value: EncodedItem) =
            writeItem(encoder, CborRaw.deserialize(value.bytes))
        override fun deserialize(decoder: Decoder): EncodedItem = EncodedItem(readItem(decoder))
    }

    private const val TEXT_TYPE_MISMATCH = "Expected start of string, but found "

    private fun readItem(decoder: Decoder): ByteArray {
        val text = try {
            decoder.decodeString()
        } catch (failure: SerializationException) {
            // The upstream decoder reports the initial byte before reading the mismatched item.
            val header = failure.message
                ?.takeIf { it.startsWith(TEXT_TYPE_MISMATCH) }
                ?.substringAfter(TEXT_TYPE_MISMATCH)
                ?.substringBefore(" (")
                ?.takeIf { it.length == 2 }
                ?.toIntOrNull(16)
                ?: throw failure
            return readNonTextItem(decoder, header)
        }
        return CborWriter.textString(text)
    }

    private fun readNonTextItem(decoder: Decoder, header: Int): ByteArray = when (header ushr 5) {
        CborWriter.MAJOR_UNSIGNED -> CborWriter.head(CborWriter.MAJOR_UNSIGNED, decoder.decodeLong().toULong())
        CborWriter.MAJOR_NEGATIVE -> CborWriter.head(CborWriter.MAJOR_NEGATIVE, (-1L - decoder.decodeLong()).toULong())
        CborWriter.MAJOR_BYTE_STRING -> CborWriter.byteString(decoder.decodeSerializableValue(ByteArraySerializer()))
        CborWriter.MAJOR_MAP -> readCollection(decoder, mapDescriptor) { CborWriter.map(it.chunked(2) { (k, v) -> k to v }) }
        CborWriter.MAJOR_ARRAY -> readCollection(decoder, listDescriptor, CborWriter::array)
        else -> when (header) {
            0xF4, 0xF5 -> byteArrayOf(if (decoder.decodeBoolean()) 0xF5.toByte() else 0xF4.toByte())
            0xF6 -> {
                decoder.decodeNull()
                byteArrayOf(0xF6.toByte())
            }
            in 0xF9..0xFB -> doubleBytes(decoder.decodeDouble())
            else -> throw SerializationException("Unsupported CBOR data item")
        }
    }

    private inline fun readCollection(decoder: Decoder, descriptor: SerialDescriptor, build: (List<ByteArray>) -> ByteArray): ByteArray {
        val composite = decoder.beginStructure(descriptor)
        val items = mutableListOf<ByteArray>()
        while (true) {
            val index = composite.decodeElementIndex(descriptor)
            if (index == CompositeDecoder.DECODE_DONE) break
            items += composite.decodeSerializableElement(descriptor, index, EncodedItemSerializer).bytes
        }
        composite.endStructure(descriptor)
        if (descriptor.kind == StructureKind.MAP && items.size % 2 != 0) throw SerializationException("Incomplete CBOR map")
        return build(items)
    }

    private fun doubleBytes(value: Double): ByteArray {
        val bits = value.toRawBits()
        return byteArrayOf(0xFB.toByte()) + ByteArray(8) { (bits shr (56 - 8 * it)).toByte() }
    }

    private fun writeItem(encoder: Encoder, value: CborRaw) {
        when (value.type) {
            CborRaw.Type.UNSIGNED_INT -> encoder.encodeSerializableValue(ULong.serializer(), value.unsignedLong())
            CborRaw.Type.NEGATIVE_INT -> encoder.encodeLong(value.long())
            CborRaw.Type.BYTE_STRING -> encoder.encodeSerializableValue(ByteArraySerializer(), value.bytes())
            CborRaw.Type.TEXT_STRING -> encoder.encodeString(value.text())
            CborRaw.Type.FALSE, CborRaw.Type.TRUE -> encoder.encodeBoolean(value.bool())
            CborRaw.Type.NULL -> encoder.encodeNull()
            CborRaw.Type.FLOAT -> encoder.encodeDouble(value.double())
            CborRaw.Type.ARRAY -> {
                val items = value.items()
                val composite = encoder.beginCollection(listDescriptor, items.size)
                items.forEachIndexed { index, item -> composite.encodeSerializableElement(listDescriptor, index, this, item) }
                composite.endStructure(listDescriptor)
            }
            CborRaw.Type.MAP -> {
                val entries = value.entries()
                val composite = encoder.beginCollection(mapDescriptor, entries.size)
                entries.forEachIndexed { index, (key, item) ->
                    composite.encodeSerializableElement(mapDescriptor, 2 * index, this, key)
                    composite.encodeSerializableElement(mapDescriptor, 2 * index + 1, this, item)
                }
                composite.endStructure(mapDescriptor)
            }
            CborRaw.Type.UNDEFINED, CborRaw.Type.SIMPLE -> throw SerializationException("Cannot encode CBOR ${value.type} structurally")
        }
    }

    /**
     * Element descriptor for any index. Every element is marked [ByteString], so byte arrays stay byte strings even when
     * the format does not set `alwaysUseByteString`, and no element is a class (which would encode `null` as `{}`).
     */
    private class AnyItemDescriptor(override val serialName: String, override val kind: SerialKind) : SerialDescriptor {
        override val elementsCount: Int get() = 2
        override fun getElementName(index: Int): String = index.toString()
        override fun getElementIndex(name: String): Int = name.toIntOrNull() ?: CompositeDecoder.UNKNOWN_NAME
        override fun getElementAnnotations(index: Int): List<Annotation> = listOf(ByteString())
        override fun getElementDescriptor(index: Int): SerialDescriptor = itemDescriptor
        override fun isElementOptional(index: Int): Boolean = false
    }

    private val itemDescriptor = PrimitiveSerialDescriptor("at.asitplus.signum.indispensable.cosef.io.CborRaw.Item", PrimitiveKind.STRING)
}
