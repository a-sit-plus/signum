@file:OptIn(ExperimentalSerializationApi::class, SealedSerializationApi::class)

package at.asitplus.signum.indispensable.cosef.io

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SealedSerializationApi
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer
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

    fun integer(value: Long): ByteArray =
        if (value >= 0) head(MAJOR_UNSIGNED, value.toULong()) else head(MAJOR_NEGATIVE, (-(value + 1)).toULong())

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
 * item structurally: it probes for the type of each item (every probe checks the major type before consuming input),
 * and writes items back through the [Encoder]. Tags are lost (the CBOR decoder consumes them before any type check),
 * integers above [Long.MAX_VALUE] are not supported, and the result uses preferred encodings. Simple values other than
 * `false`, `true` and `null` are rejected.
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

    private inline fun probe(block: () -> ByteArray): ByteArray? = try {
        block()
    } catch (_: SerializationException) {
        null
    }

    private fun readItem(decoder: Decoder): ByteArray =
        probe { CborWriter.integer(decoder.decodeLong()) }
            ?: probe { CborWriter.textString(decoder.decodeString()) }
            ?: probe { CborWriter.byteString(decoder.decodeSerializableValue(ByteArraySerializer())) }
            ?: probe { byteArrayOf(if (decoder.decodeBoolean()) 0xF5.toByte() else 0xF4.toByte()) }
            ?: probe { doubleBytes(decoder.decodeDouble()) }
            ?: probe { readCollection(decoder, mapDescriptor) { CborWriter.map(it.chunked(2) { (k, v) -> k to v }) } }
            ?: probe { readCollection(decoder, listDescriptor, CborWriter::array) }
            ?: probe {
                // only `null` is left; an empty map (which the decoder also reports as null) was handled above
                if (decoder.decodeNotNullMark()) throw SerializationException("Unsupported CBOR data item")
                decoder.decodeNull()
                byteArrayOf(0xF6.toByte())
            }
            ?: throw SerializationException("Unsupported CBOR data item")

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
            CborRaw.Type.UNSIGNED_INT, CborRaw.Type.NEGATIVE_INT -> encoder.encodeLong(value.long())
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
