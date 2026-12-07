@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.CborView
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.UnsupportedCryptoException
import kotlinx.serialization.BinaryFormat
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.cbor.ByteString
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
     * Decodes the COSE signature bytes [plainSignature] for [algorithm] through the registered
     * [CoseSignatureAlgorithmProvider]s. The result retains its [CoseSignatureValue], so that [coseBytes] reproduces
     * [plainSignature].
     *
     * The order of the parameters follows `JwsRaw.getSignature` of _Indispensable Josef_. A typed view passes the
     * algorithm of its effective header; for a `COSE_Sign` signature without one, that of the body header.
     *
     * @throws SerializationException if [algorithm] is `null` or not a [CoseAlgorithm.Signature] (e.g. a MAC), if no
     * provider handles it, or if the signature value is malformed for it (e.g. a wrong-length or DER-encoded signature
     * for a curve-bound ECDSA algorithm)
     */
    @Throws(SerializationException::class)
    fun getSignature(algorithm: CoseAlgorithm?, plainSignature: ByteArray): Signature {
        if (algorithm == null) throw SerializationException("A COSE signature requires an explicit signature algorithm")
        if (algorithm !is CoseAlgorithm.Signature)
            throw SerializationException("Unsupported algorithm for a COSE signature: $algorithm")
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
 *
 * @throws SerializationException if the bytes are no CBOR data item (unless [ByteArraySerializer] is used), or if
 * [serializer] fails on them, whatever it throws (see [decodingStep])
 */
internal fun <Payload> ByteArray.toTypedPayload(
    serializer: KSerializer<Payload>,
    // BinaryFormat, not Cbor: kotlinx has no structured CBOR, so coseCompliantSerializer is our own wrapper.
    // Deliberately this generic, so that moving to upstream CBOR later breaks nothing.
    serialFormat: BinaryFormat = coseCompliantSerializer,
): Payload {
    @Suppress("UNCHECKED_CAST")
    return when (serializer) {
        ByteArraySerializer() -> this as Payload
        CborRaw.ByteStringSerializer -> CborRaw.deserialize(this) as Payload
        else -> {
            val item = CborView.parse(this)
            val content = if (item.tags == EMBEDDED_CBOR_TAGS && item.type == CborRaw.Type.BYTE_STRING)
                item.untagged.bytes() else this
            decodingStep("COSE payload") { serialFormat.decodeFromByteArray(serializer, content) }
        }
    }
}

private val EMBEDDED_CBOR_TAGS = listOf(24uL)

/**
 * The payload bytes of a created message, the counterpart of [toTypedPayload]: a [ByteArray] as it is (it need not be
 * CBOR at all), a [CborRaw] verbatim through its [CborRaw.encoded] bytes (no tag 24 is added), and any other payload
 * as an embedded CBOR data item (RFC 8949 Section 3.4.5.1): its encoding under [coseCompliantSerializer] in a byte
 * string tagged with 24. A [ByteStringWrapper] is rejected, because the embedding already supplies the byte string
 * layer it would add.
 */
internal fun <Payload> encodePayload(payload: Payload, serializer: KSerializer<Payload>): ByteArray = when (payload) {
    is ByteArray -> payload.copyOf()
    is CborRaw -> payload.encoded
    is ByteStringWrapper<*> -> throw IllegalArgumentException("Payload must not be a ByteStringWrapper")
    else -> CborRaw.wrapFresh(coseCompliantSerializer.encodeToByteArray(serializer, payload)).embedded().encoded
}
