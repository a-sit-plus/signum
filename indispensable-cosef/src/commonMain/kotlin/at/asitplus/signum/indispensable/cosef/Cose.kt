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

/**
 * Authentication structures use the received protected header and payload bytes, never re-encoded typed views.
 *
 * The one exception is an empty protected header received as an empty map (`h'A0'`). The structures carry it as the
 * zero-length byte string. RFC 9052 Section 3 lets senders use either encoding for an empty protected bucket and has
 * recipients accept both. RFC 9052 Sections 4.4 and 6.3 put a zero-length byte string into the structure when there
 * are no protected attributes. The cose-wg reference examples (`sign-pass-01`, `mac-pass-01`) read the rules the
 * same way. On the wire, the received `h'A0'` is kept as it is.
 */
object COSE {
    /**
     * The `Sig_structure` with context `Signature1` (RFC 9052 Section 4.4) for a `COSE_Sign1`.
     * [plainProtectedHeader] is the content of the protected header byte string; an empty map (`h'A0'`) is
     * authenticated as the zero-length byte string.
     */
    fun sign1StructureInput(plainProtectedHeader: ByteArray, externalAad: ByteArray = byteArrayOf(), payload: ByteArray) =
        coseCompliantSerializer.encodeToByteArray(
            CoseStructure("Signature1", plainProtectedHeader.authenticatedProtected(), externalAad, payload)
        )

    /**
     * The `MAC_structure` with context `MAC0` (RFC 9052 Section 6.3) for a `COSE_Mac0`. [plainProtectedHeader] is the
     * content of the protected header byte string; an empty map (`h'A0'`) is authenticated as the zero-length byte
     * string.
     */
    fun mac0StructureInput(plainProtectedHeader: ByteArray, externalAad: ByteArray = byteArrayOf(), payload: ByteArray) =
        coseCompliantSerializer.encodeToByteArray(
            CoseStructure("MAC0", plainProtectedHeader.authenticatedProtected(), externalAad, payload)
        )

    /**
     * The `Sig_structure` with context `Signature` (RFC 9052 Section 4.4) for one signature of a `COSE_Sign`.
     * [bodyProtected] and [signerProtected] are the contents of the protected header byte strings of the body and of
     * the signature; an empty map (`h'A0'`) in either is authenticated as the zero-length byte string.
     */
    fun signStructureInput(bodyProtected: ByteArray, signerProtected: ByteArray, externalAad: ByteArray = byteArrayOf(), payload: ByteArray) =
        coseCompliantSerializer.encodeToByteArray(
            CoseSignStructure(
                "Signature", bodyProtected.authenticatedProtected(), signerProtected.authenticatedProtected(),
                externalAad, payload
            )
        )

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

/**
 * The protected header bytes as an authentication structure carries them: as received, except that an empty map
 * (`h'A0'`) becomes the zero-length byte string (see [COSE]).
 */
private fun ByteArray.authenticatedProtected(): ByteArray =
    if (size == 1 && this[0] == 0xA0.toByte()) byteArrayOf() else this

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
