@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.CborRawStructuralSerializer
import at.asitplus.signum.indispensable.cosef.io.CborWriter
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.cbor.ByteString
import kotlinx.serialization.cbor.CborArray

/** CBOR tags of the COSE message structures, RFC 9052, Section 2. */
internal const val COSE_SIGN_TAG = 98uL
internal const val COSE_SIGN1_TAG = 18uL
internal const val COSE_MAC0_TAG = 17uL

/**
 * Parses a top-level COSE message with [CborRaw]: an optional outer [tag], then an array of [size] items.
 * The result is byte-exact, including unknown parameters in unprotected buckets.
 */
internal fun parseCoseMessage(bytes: ByteArray, tag: ULong, size: Int, name: String): List<CborRaw> {
    val message = CborRaw.deserialize(bytes)
    if (message.tags.isNotEmpty() && message.tags != listOf(tag)) throw SerializationException("Unexpected tags ${message.tags} for $name")
    val untagged = message.untagged
    if (untagged.type != CborRaw.Type.ARRAY) throw SerializationException("$name must be an array")
    val items = untagged.items()
    if (items.size != size) throw SerializationException("$name must have $size elements")
    return items
}

internal fun CborRaw.requireByteString(what: String): ByteArray {
    if (type != CborRaw.Type.BYTE_STRING || tags.isNotEmpty()) throw SerializationException("$what must be an untagged byte string")
    return bytes()
}

internal fun CborRaw.optionalByteString(what: String): ByteArray? =
    if (type == CborRaw.Type.NULL && tags.isEmpty()) null else requireByteString(what)

internal fun encodeOptionalByteString(value: ByteArray?): ByteArray =
    value?.let { CborWriter.byteString(it) } ?: byteArrayOf(0xF6.toByte())

/** The four-element wire shape of COSE_Sign1 and COSE_Mac0, used when embedded in another serializable class. */
@Serializable
@CborArray
internal class CoseEnvelope(
    @ByteString val protectedHeader: ByteArray,
    @ByteString @Serializable(with = CborRawStructuralSerializer::class) val unprotectedHeader: CborRaw,
    @ByteString val payload: ByteArray?,
    @ByteString val authentication: ByteArray,
)

/** The COSE_Sign wire shape, used when embedded in another serializable class. */
@Serializable
@CborArray
internal class CoseSignEnvelope(
    @ByteString val protectedHeader: ByteArray,
    @ByteString @Serializable(with = CborRawStructuralSerializer::class) val unprotectedHeader: CborRaw,
    @ByteString val payload: ByteArray?,
    val signatures: List<CoseSignatureEnvelope>,
)

/** The COSE_Signature wire shape, used when embedded in another serializable class. */
@Serializable
@CborArray
internal class CoseSignatureEnvelope(
    @ByteString val protectedHeader: ByteArray,
    @ByteString @Serializable(with = CborRawStructuralSerializer::class) val unprotectedHeader: CborRaw,
    @ByteString val signature: ByteArray,
)
