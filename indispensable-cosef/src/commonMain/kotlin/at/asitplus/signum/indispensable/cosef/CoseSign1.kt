@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.contentEqualsIfArray
import at.asitplus.signum.indispensable.contentHashCodeIfArray
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.CborWriter
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.io.TransformingSerializerTemplate
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.cbor.Cbor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.serializer

/**
 * A `COSE_Sign1` ([RFC 9052, Section 4.2](https://www.rfc-editor.org/rfc/rfc9052.html#section-4.2)) with one
 * [payload] and one [signature].
 *
 * The protected and unprotected header parameters are combined into one [header]; [unprotectedLabels] identifies
 * the unprotected ones. [raw] retains the original [Raw] representation, including the bytes the signature covers.
 *
 * Decode received bytes with `CoseSign1<H, P>(bytes)` or [Raw.typed]. Create signed values through [CoseSigner].
 * Decoding does not verify the signature: verify [signature] over [signatureInput].
 */
@Serializable(with = CoseSign1Serializer::class)
class CoseSign1<out H : CoseHeader, out P> internal constructor(
    override val raw: Raw,
    override val payload: P?,
    internal val wrappedHeader: CoseHeaderWrapped<H>,
    /** Exact external content retained on detached creation; absent when decoding a detached message. */
    val detachedPayload: ByteArray? = null,
) : CoseTyped<CoseSign1.Raw, H, P>() {

    /** The effective header: the union of the protected and the unprotected bucket. */
    val header: H get() = wrappedHeader.header

    /** Labels of the parameters in the unprotected bucket. */
    val unprotectedLabels: Set<CoseHeaderLabel> get() = wrappedHeader.unprotectedLabels

    /** `true` if the payload is not part of the message (`nil` on the wire). */
    val isDetached: Boolean get() = raw.plainPayload == null

    /** The signature, decoded for the algorithm in [header]. */
    val signature: Signature = COSE.getSignature(raw.plainSignature, header)

    /** The `Sig_structure` the signature covers, see [Raw.signatureInput]. */
    fun signatureInput(externalAad: ByteArray = byteArrayOf(), detachedPayload: ByteArray? = null): ByteArray =
        raw.signatureInput(externalAad, detachedPayload)

    override fun encodeToByteArray(): ByteArray = raw.encodeToByteArray()

    override fun equals(other: Any?) = other is CoseSign1<*, *> && raw == other.raw && header == other.header &&
            (payload?.contentEqualsIfArray(other.payload) ?: (other.payload == null))

    override fun hashCode() = 31 * (31 * raw.hashCode() + header.hashCode()) + (payload?.contentHashCodeIfArray() ?: 0)

    override fun toString(): String = "CoseSign1(header=$header, unprotectedLabels=$unprotectedLabels, payload=$payload, raw=$raw)"

    /**
     * `COSE_Sign1` over-the-wire format: the protected header bytes, the unprotected header map as a [CborRaw], the
     * payload bytes (`null` if detached) and the signature bytes.
     *
     * Parse received bytes with `Raw(bytes)` and write them with [encodeToByteArray]: both are byte-exact, so a
     * forwarded message keeps unknown unprotected parameters and their encoding. When a `Raw` is embedded inline in
     * another serializable class, its serializer cannot access the bytes of the unprotected map. It rebuilds the map
     * from its items instead, which drops CBOR tags inside it and normalizes its encoding.
     *
     * Use [typed] to decode a [CoseSign1] view.
     */
    @Serializable(with = CoseSign1RawSerializer::class)
    class Raw internal constructor(
        val plainProtectedHeader: ByteArray,
        val unprotectedHeader: CborRaw,
        val plainPayload: ByteArray?,
        val plainSignature: ByteArray,
    ) {
        init {
            unprotectedHeader.requireHeaderMap()
        }

        /**
         * The `Sig_structure` with context `Signature1` (RFC 9052, Section 4.4), built from the received protected
         * header bytes (an empty map, `h'A0'`, as the zero-length byte string, see [COSE]). [detachedPayload] must be
         * set exactly if the payload is detached.
         */
        fun signatureInput(externalAad: ByteArray = byteArrayOf(), detachedPayload: ByteArray? = null): ByteArray =
            COSE.sign1StructureInput(plainProtectedHeader, externalAad, authenticationPayload(plainPayload, detachedPayload))

        /**
         * Decodes the payload with [serializer]. A byte string tagged with 24 is unwrapped; [CborRaw.ByteStringSerializer]
         * keeps the payload bytes as a [CborRaw].
         * @throws IllegalStateException if the payload is detached
         */
        @Throws(Throwable::class)
        fun <P> getPayload(serializer: KSerializer<P>, payloadFormat: Cbor = coseCompliantSerializer): P =
            checkNotNull(plainPayload) { "Payload is detached" }.toTypedPayload(serializer, payloadFormat)

        /** Decodes the payload with a serializer found at compile time, see the non-reified overload. */
        @Throws(Throwable::class)
        inline fun <reified P> getPayload(payloadFormat: Cbor = coseCompliantSerializer): P =
            getPayload(payloadFormat.serializersModule.serializer<P>(), payloadFormat)

        /** Decodes a typed view using explicit payload and header serializers, retaining this raw message. */
        @Throws(IllegalArgumentException::class, SerializationException::class)
        fun <H : CoseHeader, P> typed(
            payloadSerializer: KSerializer<P>,
            headerSerializer: KSerializer<H>,
            serialFormat: Cbor = coseCompliantSerializer,
        ): CoseSign1<H, P> = CoseSign1(
            this,
            plainPayload?.toTypedPayload(payloadSerializer, serialFormat),
            CoseHeaderWrapped.fromParts(headerSerializer, plainProtectedHeader, unprotectedHeader, serialFormat),
        )

        /** Decodes a typed view while [H] and [P] are still reified at the call site. */
        @Throws(IllegalArgumentException::class, SerializationException::class)
        inline fun <reified H : CoseHeader, reified P> typed(serialFormat: Cbor = coseCompliantSerializer): CoseSign1<H, P> =
            typed(serialFormat.serializersModule.serializer<P>(), serialFormat.serializersModule.serializer<H>(), serialFormat)

        /** The untagged CBOR encoding, with the unprotected header written verbatim. */
        fun encodeToByteArray(): ByteArray = byteArrayOf(0x84.toByte()) + CborWriter.byteString(plainProtectedHeader) +
                unprotectedHeader.encoded + encodeOptionalByteString(plainPayload) + CborWriter.byteString(plainSignature)

        override fun equals(other: Any?) = other is Raw && encodeToByteArray().contentEquals(other.encodeToByteArray())
        override fun hashCode() = encodeToByteArray().contentHashCode()
        override fun toString(): String = "CoseSign1.Raw(protectedHeader=${plainProtectedHeader.toHexString()}, " +
                "unprotectedHeader=$unprotectedHeader, payload=${plainPayload?.toHexString()}, signature=${plainSignature.toHexString()})"

        companion object {
            /**
             * Parses a `COSE_Sign1`, optionally tagged with 18, byte-exactly.
             * @throws SerializationException if [bytes] are no well-formed `COSE_Sign1`
             */
            @Throws(SerializationException::class)
            operator fun invoke(bytes: ByteArray): Raw {
                val items = parseCoseMessage(bytes, COSE_SIGN1_TAG, 4, "COSE_Sign1")
                return Raw(
                    items[0].requireByteString("protected"),
                    items[1].requireHeaderMap(),
                    items[2].optionalByteString("payload"),
                    items[3].requireByteString("signature"),
                )
            }
        }
    }

    companion object {
        /** Parses [bytes] byte-exactly and decodes a typed view. */
        @Throws(IllegalArgumentException::class, SerializationException::class)
        inline operator fun <reified H : CoseHeader, reified P> invoke(bytes: ByteArray, serialFormat: Cbor = coseCompliantSerializer): CoseSign1<H, P> =
            Raw(bytes).typed<H, P>(serialFormat)
    }
}

/** Serializes a [CoseSign1.Raw] when embedded in another serializable class; see [CoseSign1.Raw] for its limits. */
object CoseSign1RawSerializer : KSerializer<CoseSign1.Raw> {
    override val descriptor = CoseEnvelope.serializer().descriptor
    override fun serialize(encoder: Encoder, value: CoseSign1.Raw) = encoder.encodeSerializableValue(
        CoseEnvelope.serializer(),
        CoseEnvelope(value.plainProtectedHeader, value.unprotectedHeader, value.plainPayload, value.plainSignature),
    )

    override fun deserialize(decoder: Decoder): CoseSign1.Raw = decoder.decodeSerializableValue(CoseEnvelope.serializer())
        .let { CoseSign1.Raw(it.protectedHeader, it.unprotectedHeader, it.payload, it.authentication) }
}

/** Serializes a [CoseSign1] through its raw representation. */
class CoseSign1Serializer<H : CoseHeader, P>(
    headerSerializer: KSerializer<H>,
    payloadSerializer: KSerializer<P>,
) : TransformingSerializerTemplate<CoseSign1<H, P>, CoseSign1.Raw>(
    parent = CoseSign1RawSerializer,
    serialName = "CoseSign1",
    encodeAs = { it.raw },
    decodeAs = { it.typed(payloadSerializer, headerSerializer) },
)
