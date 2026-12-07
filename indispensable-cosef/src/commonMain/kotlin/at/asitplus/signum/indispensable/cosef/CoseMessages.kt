@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.CborWriter
import kotlinx.serialization.SerializationException
import kotlinx.serialization.descriptors.SerialDescriptor

/**
 * The items of a COSE message: an optional outer [tag], then an array of [size] items. `Raw(bytes)` and the message
 * serializers both parse with this, so that a message is accepted or rejected the same way on every path.
 * @throws SerializationException if this is no such message
 */
internal fun CborRaw.coseMessageItems(tag: ULong, size: Int, name: String): List<CborRaw> {
    if (tags.isNotEmpty() && tags != listOf(tag)) throw SerializationException("Unexpected tags $tags for $name")
    val untagged = untagged
    if (untagged.type != CborRaw.Type.ARRAY) throw SerializationException("$name must be an array")
    val items = untagged.items()
    if (items.size != size) throw SerializationException("$name must have $size elements")
    return items
}

/**
 * The descriptor of a COSE message serializer: kotlinx sees a message as one opaque CBOR item, which the serializer
 * hands to [CborRaw.InlineSerializer].
 */
internal fun coseMessageDescriptor(serialName: String): SerialDescriptor =
    SerialDescriptor(serialName, CborRaw.InlineSerializer.descriptor)

internal fun CborRaw.requireByteString(what: String): ByteArray {
    if (type != CborRaw.Type.BYTE_STRING || tags.isNotEmpty()) throw SerializationException("$what must be an untagged byte string")
    return bytes()
}

internal fun CborRaw.optionalByteString(what: String): ByteArray? =
    if (type == CborRaw.Type.NULL && tags.isEmpty()) null else requireByteString(what)

internal fun encodeOptionalByteString(value: ByteArray?): ByteArray =
    value?.let { CborWriter.byteString(it) } ?: byteArrayOf(0xF6.toByte())

/**
 * Runs [block], a step of decoding a received COSE message that calls into code this module does not control (a
 * header or payload serializer), and turns what it throws into a [SerializationException] with the original as its
 * cause, so that every decoding failure is a [SerializationException]. A [SerializationException] and an
 * [UnsupportedCryptoException] (missing semantics: an algorithm no provider claims) pass unchanged; fatal errors and
 * cancellation propagate.
 */
internal inline fun <T> decodingStep(what: String, block: () -> T): T =
    catchingUnwrapped(block).getOrElse { throw it.asDecodingFailure(what) }

/** This failure as a decoding failure of [what], see [decodingStep]. */
internal fun Throwable.asDecodingFailure(what: String): Throwable = when (this) {
    is SerializationException, is UnsupportedCryptoException -> this
    else -> SerializationException("Malformed $what: $message", this)
}
