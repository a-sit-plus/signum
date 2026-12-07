@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import kotlinx.serialization.BinaryFormat
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.serializer

/**
 * Retained wire bytes of the COSE messages: [CoseSign1.Raw], [CoseMac0.Raw] and [CoseSign.Raw]. This mirrors `JwsRaw`
 * of _Indispensable Josef_.
 *
 * Use the corresponding [CoseTyped] view to decode the headers, the payload and the signatures or tag. Decode a message
 * whose type you do not know with [CoseRawSerializer], which picks the type by the outer COSE tag.
 */
@Serializable(with = CoseRawSerializer::class)
sealed class CoseRaw {
    /** The content of the protected header byte string, as received: zero-length or an encoded map. */
    abstract val plainProtectedHeader: ByteArray

    /** The unprotected header map, as received. */
    abstract val unprotectedHeader: CborRaw

    /** The payload bytes, `null` if the payload is detached (`nil` on the wire). */
    abstract val plainPayload: ByteArray?

    /**
     * Decodes the payload with [serializer]. A byte string tagged with 24 is unwrapped; [CborRaw.ByteStringSerializer]
     * keeps the payload bytes as a [CborRaw].
     * @throws IllegalStateException if the payload is detached
     */
    @Throws(Throwable::class)
    fun <P> getPayload(
        serializer: KSerializer<P>,
        // BinaryFormat, not Cbor: kotlinx has no structured CBOR, so coseCompliantSerializer is our own wrapper.
        // Deliberately this generic, so that moving to upstream CBOR later breaks nothing.
        payloadFormat: BinaryFormat = coseCompliantSerializer,
    ): P =
        checkNotNull(plainPayload) { "Payload is detached" }.toTypedPayload(serializer, payloadFormat)

    /** Decodes the payload with a serializer found at compile time, see the non-reified overload. */
    @Throws(Throwable::class)
    inline fun <reified P> getPayload(
        // BinaryFormat, not Cbor: kotlinx has no structured CBOR, so coseCompliantSerializer is our own wrapper.
        // Deliberately this generic, so that moving to upstream CBOR later breaks nothing.
        payloadFormat: BinaryFormat = coseCompliantSerializer,
    ): P =
        getPayload(payloadFormat.serializersModule.serializer<P>(), payloadFormat)

    /**
     * The CBOR encoding. A received message comes back exactly as it was received: tagged if it arrived tagged,
     * indefinite lengths included. A created one is untagged, uses definite lengths and writes the unprotected
     * header verbatim.
     */
    abstract fun encodeToByteArray(): ByteArray

    /** This message as one [CborRaw], for its serializer. */
    internal abstract fun toCborRaw(): CborRaw

    internal companion object {
        /**
         * Parses a received COSE message of the type its outer tag names, with the parser of that type, as
         * [CoseRawSerializer] does.
         * @throws SerializationException if the message is untagged, its tag names no COSE message type this module
         * models, or it is no well-formed message of that type
         */
        fun fromCbor(message: CborRaw): CoseRaw = when (val tag = message.tags.firstOrNull()) {
            CoseSign1.CBOR_TAG -> CoseSign1.Raw.fromCbor(message)
            CoseMac0.CBOR_TAG -> CoseMac0.Raw.fromCbor(message)
            CoseSign.CBOR_TAG -> CoseSign.Raw.fromCbor(message)
            null -> throw SerializationException(
                "An untagged COSE message has no known type: decode it as CoseSign1.Raw, CoseMac0.Raw or CoseSign.Raw"
            )

            else -> throw SerializationException("CBOR tag $tag is not the tag of COSE_Sign1, COSE_Mac0 or COSE_Sign")
        }
    }
}

/**
 * Serializes any [CoseRaw], top-level or embedded in another serializable class, byte-exactly.
 *
 * Decoding picks the message type by the outer COSE tag (RFC 9052, Section 2): 18 for [CoseSign1.Raw], 17 for
 * [CoseMac0.Raw] and 98 for [CoseSign.Raw], and then parses exactly as the serializer of that type does. An untagged
 * message, or one with another tag, fails with a [SerializationException], since its type is unknown. Encoding writes
 * the message as its own serializer does. It works under [coseCompliantSerializer] only.
 */
object CoseRawSerializer : KSerializer<CoseRaw> {
    override val descriptor = coseMessageDescriptor("at.asitplus.signum.indispensable.cosef.CoseRaw")

    override fun serialize(encoder: Encoder, value: CoseRaw) =
        encoder.encodeSerializableValue(CborRaw.InlineSerializer, value.toCborRaw())

    override fun deserialize(decoder: Decoder): CoseRaw =
        CoseRaw.fromCbor(decoder.decodeSerializableValue(CborRaw.InlineSerializer))
}
