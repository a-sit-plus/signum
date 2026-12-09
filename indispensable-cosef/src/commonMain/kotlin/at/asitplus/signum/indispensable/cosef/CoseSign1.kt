@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.contentEqualsIfArray
import at.asitplus.signum.indispensable.contentHashCodeIfArray
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.CborView
import at.asitplus.signum.indispensable.cosef.io.decodeCurrentView
import at.asitplus.signum.indispensable.cosef.io.CborWriter
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.io.TransformingSerializerTemplate
import kotlinx.serialization.BinaryFormat
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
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
 * Decode received bytes with `CoseSign1<H, P>(bytes)` or [typed]. Create signed values through [CoseSigner].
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
    val unprotectedLabels: Set<CoseIdentifier> get() = wrappedHeader.unprotectedLabels

    /** `true` if the payload is not part of the message (`nil` on the wire). */
    val isDetached: Boolean get() = raw.plainPayload == null

    /** The signature, decoded for the algorithm in [header]. */
    val signature: Signature = COSE.getSignature(header.algorithm, raw.plainSignature)

    /** The `Sig_structure` the signature covers, see [Raw.signatureInput]. */
    fun signatureInput(externalAad: ByteArray = byteArrayOf(), detachedPayload: ByteArray? = null): ByteArray =
        raw.signatureInput(externalAad, detachedPayload)

    override fun equals(other: Any?) = other is CoseSign1<*, *> && raw == other.raw && header == other.header &&
            (payload?.contentEqualsIfArray(other.payload) ?: (other.payload == null))

    override fun hashCode() = 31 * (31 * raw.hashCode() + header.hashCode()) + (payload?.contentHashCodeIfArray() ?: 0)

    /**
     * `COSE_Sign1` over-the-wire format: the protected header bytes, the unprotected header map as a [CborRaw], the
     * payload bytes (`null` if detached) and the signature bytes.
     *
     * Parse received bytes with `Raw(bytes)` and write them with [encodeToByteArray]. What the signature covers stays
     * verbatim: the protected header bytes, the payload and the signature. Everything else round-trips to an equal
     * message: the unprotected header is written as received, the outer array with a definite length, and the outer
     * tag only if you ask for it. To forward a message byte-exactly, send the bytes you received. The serializer,
     * top-level or embedded in another serializable class, accepts and rejects exactly what `Raw(bytes)` does. It
     * works under [coseCompliantSerializer] only.
     *
     * Use [typed] to decode a [CoseSign1] view.
     */
    @Serializable(with = CoseSign1RawSerializer::class)
    class Raw internal constructor(
        override val plainProtectedHeader: ByteArray,
        override val unprotectedHeader: CborRaw,
        override val plainPayload: ByteArray?,
        val plainSignature: ByteArray,
    ) : CoseRaw() {
        init {
            val _ = unprotectedHeader.view.requireHeaderMap()
        }

        /**
         * The `Sig_structure` with context `Signature1` (RFC 9052, Section 4.4), built from the received protected
         * header bytes (an empty map, `h'A0'`, as the zero-length byte string, see [COSE]). [detachedPayload] must be
         * set exactly if the payload is detached.
         */
        fun signatureInput(externalAad: ByteArray = byteArrayOf(), detachedPayload: ByteArray? = null): ByteArray =
            COSE.sign1StructureInput(plainProtectedHeader, externalAad, authenticationPayload(plainPayload, detachedPayload))

        override fun encodeToByteArray(tagged: Boolean): ByteArray = encodeCoseMessage(
            CBOR_TAG, tagged, listOf(
                CborWriter.byteString(plainProtectedHeader),
                unprotectedHeader.encoded,
                encodeOptionalByteString(plainPayload),
                CborWriter.byteString(plainSignature),
            )
        )

        override fun toCborRaw(tagged: Boolean): CborRaw = CborRaw.wrapFresh(encodeToByteArray(tagged))

        override fun equals(other: Any?) = other is Raw &&
                plainProtectedHeader.contentEquals(other.plainProtectedHeader) &&
                unprotectedHeader == other.unprotectedHeader &&
                plainPayload.contentEquals(other.plainPayload) &&
                plainSignature.contentEquals(other.plainSignature)

        override fun hashCode() = 31 * (31 * (31 * plainProtectedHeader.contentHashCode() + unprotectedHeader.hashCode()) +
                plainPayload.contentHashCode()) + plainSignature.contentHashCode()

        override fun toString(): String = "CoseSign1.Raw(protectedHeader=${plainProtectedHeader.toHexString()}, " +
                "unprotectedHeader=$unprotectedHeader, payload=${plainPayload?.toHexString()}, signature=${plainSignature.toHexString()})"

        companion object {
            /**
             * Parses a `COSE_Sign1`, optionally tagged with 18. Nothing references [bytes] afterwards.
             * @throws SerializationException if [bytes] are no well-formed `COSE_Sign1`
             */
            @Throws(SerializationException::class)
            operator fun invoke(bytes: ByteArray): Raw = fromCbor(CborView.parse(bytes))

            /** Parses a received `COSE_Sign1`, as `Raw(bytes)` and [CoseSign1RawSerializer] do. */
            internal fun fromCbor(message: CborView): Raw {
                val items = message.coseMessageItems(CBOR_TAG, 4, "COSE_Sign1")
                return Raw(
                    items[0].requireByteString("protected"),
                    items[1].requireHeaderMap().toCborRaw(),
                    items[2].optionalByteString("payload"),
                    items[3].requireByteString("signature"),
                )
            }
        }
    }

    companion object {
        /** The CBOR tag of a `COSE_Sign1` (RFC 9052, Section 2). */
        const val CBOR_TAG: ULong = 18uL

        /**
         * Parses [bytes] and decodes a typed view.
         * @throws SerializationException if [bytes] are no well-formed `COSE_Sign1` or do not decode, see [typed]
         */
        @Throws(SerializationException::class, UnsupportedCryptoException::class)
        inline operator fun <reified H : CoseHeader, reified P> invoke(
            bytes: ByteArray,
            // BinaryFormat, not Cbor: kotlinx has no structured CBOR, so coseCompliantSerializer is our own wrapper.
            // Deliberately this generic, so that moving to upstream CBOR later breaks nothing.
            serialFormat: BinaryFormat = coseCompliantSerializer,
        ): CoseSign1<H, P> =
            Raw(bytes).typed<H, P>(serialFormat)
    }
}

/** Decodes a [CoseSign1] view while [H] and [P] are still reified at the call site. See the non-reified overload. */
@Throws(SerializationException::class, UnsupportedCryptoException::class)
inline fun <reified H : CoseHeader, reified P> CoseSign1.Raw.typed(
    // BinaryFormat, not Cbor: kotlinx has no structured CBOR, so coseCompliantSerializer is our own wrapper.
    // Deliberately this generic, so that moving to upstream CBOR later breaks nothing.
    serialFormat: BinaryFormat = coseCompliantSerializer,
): CoseSign1<H, P> = typed(
    payloadSerializer = serialFormat.serializersModule.serializer<P>(),
    headerSerializer = serialFormat.serializersModule.serializer<H>(),
    serialFormat = serialFormat,
)

/**
 * Decodes a [CoseSign1] view using explicit payload and header serializers, retaining this raw message.
 *
 * @throws SerializationException if a header bucket is malformed or violates RFC 9052, the header or the payload
 * does not decode, or the signature does not decode for its algorithm (see [COSE.getSignature])
 */
@Throws(SerializationException::class, UnsupportedCryptoException::class)
fun <H : CoseHeader, P> CoseSign1.Raw.typed(
    payloadSerializer: KSerializer<P>,
    headerSerializer: KSerializer<H>,
    // BinaryFormat, not Cbor: kotlinx has no structured CBOR, so coseCompliantSerializer is our own wrapper.
    // Deliberately this generic, so that moving to upstream CBOR later breaks nothing.
    serialFormat: BinaryFormat = coseCompliantSerializer,
): CoseSign1<H, P> = CoseSign1(
    this,
    plainPayload?.toTypedPayload(payloadSerializer, serialFormat),
    CoseHeaderWrapped.fromParts(headerSerializer, plainProtectedHeader, unprotectedHeader, serialFormat),
)

/**
 * Serializes a [CoseSign1.Raw], top-level or embedded in another serializable class, as
 * [CoseSign1.Raw.encodeToByteArray] writes it (untagged), and accepts and rejects exactly what `CoseSign1.Raw(bytes)`
 * does. It works under [coseCompliantSerializer] only.
 */
object CoseSign1RawSerializer : KSerializer<CoseSign1.Raw> {
    override val descriptor = coseMessageDescriptor("at.asitplus.signum.indispensable.cosef.CoseSign1.Raw")
    override fun serialize(encoder: Encoder, value: CoseSign1.Raw) =
        encoder.encodeSerializableValue(CborRaw.InlineSerializer, value.toCborRaw(tagged = false))

    override fun deserialize(decoder: Decoder): CoseSign1.Raw =
        CoseSign1.Raw.fromCbor(decoder.decodeCurrentView())
}

/**
 * Serializes a [CoseSign1] through its raw representation, see [CoseSign1RawSerializer]. A message that does not
 * decode as a typed view fails with a [SerializationException].
 */
class CoseSign1Serializer<H : CoseHeader, P>(
    headerSerializer: KSerializer<H>,
    payloadSerializer: KSerializer<P>,
) : TransformingSerializerTemplate<CoseSign1<H, P>, CoseSign1.Raw>(
    parent = CoseSign1RawSerializer,
    serialName = "CoseSign1",
    encodeAs = { it.raw },
    decodeAs = { it.typed(payloadSerializer, headerSerializer) },
)
