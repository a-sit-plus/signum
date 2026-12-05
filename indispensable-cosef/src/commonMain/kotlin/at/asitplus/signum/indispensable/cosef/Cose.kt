@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapperSerializer
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.UnsupportedCryptoException
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.cbor.ByteString
import kotlinx.serialization.cbor.Cbor
import kotlinx.serialization.cbor.CborArray
import kotlinx.serialization.encodeToByteArray

/** Authentication structures use received protected and payload bytes, never re-encoded typed views. */
object COSE {
    fun sign1StructureInput(plainProtectedHeader: ByteArray, externalAad: ByteArray = byteArrayOf(), payload: ByteArray) =
        coseCompliantSerializer.encodeToByteArray(CoseStructure("Signature1", plainProtectedHeader, externalAad, payload))

    fun mac0StructureInput(plainProtectedHeader: ByteArray, externalAad: ByteArray = byteArrayOf(), payload: ByteArray) =
        coseCompliantSerializer.encodeToByteArray(CoseStructure("MAC0", plainProtectedHeader, externalAad, payload))

    fun signStructureInput(bodyProtected: ByteArray, signerProtected: ByteArray, externalAad: ByteArray = byteArrayOf(), payload: ByteArray) =
        coseCompliantSerializer.encodeToByteArray(CoseSignStructure("Signature", bodyProtected, signerProtected, externalAad, payload))

    /**
     * Decodes [plainSignature] for the signature algorithm of [header] (or of [fallbackHeader], if [header] has none)
     * through the registered [CoseSignatureAlgorithmProvider]s. The result retains its [CoseSignatureValue], so that
     * [coseBytes] reproduces [plainSignature].
     *
     * @throws IllegalArgumentException if the effective algorithm is not a [CoseAlgorithm.Signature] (e.g. a MAC)
     * @throws SerializationException if no provider handles the algorithm or the signature value is malformed for it
     * (e.g. a wrong-length or DER-encoded signature for a curve-bound ECDSA algorithm)
     */
    fun getSignature(plainSignature: ByteArray, header: CoseHeader, fallbackHeader: CoseHeader? = null): Signature {
        val algorithm = (header.algorithm ?: fallbackHeader?.algorithm) as? CoseAlgorithm.Signature
            ?: throw IllegalArgumentException("An explicit signature algorithm is required")
        return try {
            decodeCoseSignature(algorithm.algorithm, CoseSignatureValue(plainSignature))
        } catch (e: UnsupportedCryptoException) {
            throw SerializationException("Invalid COSE signature for $algorithm: ${e.message}", e)
        }
    }
}

@Serializable
@CborArray
internal data class CoseStructure(
    val context: String,
    @ByteString val plainProtectedHeader: ByteArray,
    @ByteString val externalAad: ByteArray,
    @ByteString val payload: ByteArray,
)

@Serializable
@CborArray
private data class CoseSignStructure(
    val context: String,
    @ByteString val bodyProtected: ByteArray,
    @ByteString val signerProtected: ByteArray,
    @ByteString val externalAad: ByteArray,
    @ByteString val payload: ByteArray,
)

internal fun authenticationPayload(attached: ByteArray?, detached: ByteArray?): ByteArray =
    if (attached != null) {
        require(detached == null) { "Payload is attached; detachedPayload must not be set" }
        attached
    } else requireNotNull(detached) { "Payload is detached; supply detachedPayload" }

/**
 * Decodes the content of the payload byte string deterministically:
 * - [ByteArraySerializer]: the bytes as they are (they need not be CBOR at all),
 * - [CborRaw.ByteStringSerializer]: the bytes as a [CborRaw] (the payload bytes are the CBOR data item, no further
 *   byte string layer is expected),
 * - any other serializer: an embedded CBOR data item (a byte string tagged with 24) is decoded from the content of
 *   that byte string, everything else is decoded directly.
 */
internal fun <Payload> ByteArray.toTypedPayload(
    serializer: KSerializer<Payload>,
    serialFormat: Cbor = coseCompliantSerializer,
): Payload {
    @Suppress("UNCHECKED_CAST")
    return when (serializer) {
        ByteArraySerializer() -> this as Payload
        CborRaw.ByteStringSerializer -> CborRaw.deserialize(this) as Payload
        else -> {
            val raw = CborRaw.deserialize(this)
            if (raw.tags == EMBEDDED_CBOR_TAGS && raw.type == CborRaw.Type.BYTE_STRING)
                serialFormat.decodeFromByteArray(serializer, raw.untagged.bytes())
            else
                serialFormat.decodeFromByteArray(serializer, this)
        }
    }
}

private val EMBEDDED_CBOR_TAGS = listOf(24uL)

/**
 * Legacy encoding policy: byte arrays are opaque; a [CborRaw] is used verbatim via its [CborRaw.encoded] bytes
 * (without tag 24); other payloads are tag 24 wrapping an encoded CBOR byte string.
 */
internal fun <Payload> encodePayload(payload: Payload, serializer: KSerializer<Payload>): ByteArray = when (payload) {
    is ByteArray -> payload.copyOf()
    is CborRaw -> payload.encoded
    is ByteStringWrapper<*> -> throw IllegalArgumentException("Payload must not be a ByteStringWrapper")
    else -> coseCompliantSerializer.encodeToByteArray(ByteStringWrapperSerializer(serializer), ByteStringWrapper(payload)).wrapInCborTag(24)
}
