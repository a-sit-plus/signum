@file:OptIn(ExperimentalSerializationApi::class, SealedSerializationApi::class)

package at.asitplus.signum.indispensable.cosef.io

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SealedSerializationApi
import kotlinx.serialization.SerializationException
import kotlinx.serialization.cbor.ByteString
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.descriptors.SerialKind
import kotlinx.serialization.descriptors.StructureKind
import kotlinx.serialization.encoding.CompositeDecoder

/** Writes CBOR heads and containers with preferred (shortest) definite-length encodings. */
internal object CborWriter {
    const val MAJOR_BYTE_STRING = 2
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
 * The [SerializationException] for decoding or encoding a [CborRaw], or a COSE structure that holds one, outside
 * [StructuredCose]. Its message names [coseCompliantSerializer], which is what the caller needs instead.
 */
internal fun needsStructuredCose(): SerializationException = SerializationException(
    "CborRaw values, and the COSE structures that hold them, need coseCompliantSerializer: a plain kotlinx Cbor " +
        "(such as coseCompliantSerializer.cbor) or any other format cannot keep them byte-exact"
)

private val itemDescriptor = PrimitiveSerialDescriptor("at.asitplus.signum.indispensable.cosef.io.CborRaw.Item", PrimitiveKind.STRING)

/** The descriptor of [CborRaw.InlineSerializer]: any CBOR data item. */
internal val cborRawInlineDescriptor: SerialDescriptor =
    AnyItemDescriptor("at.asitplus.signum.indispensable.cosef.io.CborRaw.Inline", StructureKind.MAP)

/**
 * Any CBOR map, element by element (keys at even, values at odd indices), for serializers that write a map entry by
 * entry. A `ByteArray` element is written as a byte string.
 */
internal val cborRawMapDescriptor: SerialDescriptor =
    AnyItemDescriptor("at.asitplus.signum.indispensable.cosef.io.CborRaw.Map", StructureKind.MAP)

/**
 * Element descriptor for any index. Every element is a primitive marked [ByteString], so kotlinx writes a `ByteArray`
 * element as a byte string under any `Cbor` configuration.
 */
private class AnyItemDescriptor(override val serialName: String, override val kind: SerialKind) : SerialDescriptor {
    override val elementsCount: Int get() = 2
    override fun getElementName(index: Int): String = index.toString()
    override fun getElementIndex(name: String): Int = name.toIntOrNull() ?: CompositeDecoder.UNKNOWN_NAME
    override fun getElementAnnotations(index: Int): List<Annotation> = listOf(ByteString())
    override fun getElementDescriptor(index: Int): SerialDescriptor = itemDescriptor
    override fun isElementOptional(index: Int): Boolean = false
}
