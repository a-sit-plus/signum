@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.UnsupportedCryptoException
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
 * A `COSE_Mac0` ([RFC 9052, Section 6.2](https://www.rfc-editor.org/rfc/rfc9052.html#section-6.2)) with one
 * [payload] and one MAC [tag].
 *
 * The protected and unprotected header parameters are combined into one [header]; [unprotectedLabels] identifies
 * the unprotected ones. [raw] retains the original [Raw] representation, including the bytes the tag covers.
 *
 * Decode received bytes with `CoseMac0<H, P>(bytes)` or [typed]. Create MACed values through [CoseMacCreator].
 * Decoding does not verify the tag: recompute it over [macInput] with the trusted key and compare.
 */
@Serializable(with = CoseMac0Serializer::class)
class CoseMac0<out H : CoseHeader, out P> internal constructor(
    override val raw: Raw,
    override val payload: P?,
    internal val wrappedHeader: CoseHeaderWrapped<H>,
    /** Exact external content retained on detached creation; absent when decoding a detached message. */
    val detachedPayload: ByteArray? = null,
) : CoseTyped<CoseMac0.Raw, H, P>() {

    /** The effective header: the union of the protected and the unprotected bucket. */
    val header: H get() = wrappedHeader.header

    /** Labels of the parameters in the unprotected bucket. */
    val unprotectedLabels: Set<CoseIdentifier> get() = wrappedHeader.unprotectedLabels

    /** `true` if the payload is not part of the message (`nil` on the wire). */
    val isDetached: Boolean get() = raw.plainPayload == null

    /** The MAC tag. */
    val tag: ByteArray get() = raw.plainTag

    /** The `MAC_structure` the tag covers, see [Raw.macInput]. */
    fun macInput(externalAad: ByteArray = byteArrayOf(), detachedPayload: ByteArray? = null): ByteArray =
        raw.macInput(externalAad, detachedPayload)

    override fun equals(other: Any?) = other is CoseMac0<*, *> && raw == other.raw && header == other.header &&
            (payload?.contentEqualsIfArray(other.payload) ?: (other.payload == null))

    override fun hashCode() = 31 * (31 * raw.hashCode() + header.hashCode()) + (payload?.contentHashCodeIfArray() ?: 0)

    /**
     * `COSE_Mac0` over-the-wire format: the protected header bytes, the unprotected header map as a [CborRaw], the
     * payload bytes (`null` if detached) and the tag.
     *
     * Parse received bytes with `Raw(bytes)` and write them with [encodeToByteArray]. What the MAC covers stays
     * verbatim: the protected header bytes, the payload and the tag. Everything else round-trips to an equal message:
     * the unprotected header is written as received, the outer array with a definite length, and the outer COSE tag
     * only if you ask for it. To forward a message byte-exactly, send the bytes you received. The serializer,
     * top-level or embedded in another serializable class, accepts and rejects exactly what `Raw(bytes)` does. It
     * works under [coseCompliantSerializer] only.
     *
     * Use [typed] to decode a [CoseMac0] view.
     */
    @Serializable(with = CoseMac0RawSerializer::class)
    class Raw internal constructor(
        override val plainProtectedHeader: ByteArray,
        override val unprotectedHeader: CborRaw,
        override val plainPayload: ByteArray?,
        /** The MAC tag. */
        val plainTag: ByteArray,
    ) : CoseRaw() {
        init {
            val _ = unprotectedHeader.view.requireHeaderMap()
        }

        /**
         * The `MAC_structure` with context `MAC0` (RFC 9052, Section 6.3), built from the received protected header
         * bytes (an empty map, `h'A0'`, as the zero-length byte string, see [COSE]). [detachedPayload] must be set
         * exactly if the payload is detached.
         */
        fun macInput(externalAad: ByteArray = byteArrayOf(), detachedPayload: ByteArray? = null): ByteArray =
            COSE.mac0StructureInput(plainProtectedHeader, externalAad, authenticationPayload(plainPayload, detachedPayload))

        override fun encodeToByteArray(tagged: Boolean): ByteArray = encodeCoseMessage(
            CBOR_TAG, tagged, listOf(
                CborWriter.byteString(plainProtectedHeader),
                unprotectedHeader.encoded,
                encodeOptionalByteString(plainPayload),
                CborWriter.byteString(plainTag),
            )
        )

        override fun toCborRaw(tagged: Boolean): CborRaw = CborRaw.wrapFresh(encodeToByteArray(tagged))

        override fun equals(other: Any?) = other is Raw &&
                plainProtectedHeader.contentEquals(other.plainProtectedHeader) &&
                unprotectedHeader == other.unprotectedHeader &&
                plainPayload.contentEquals(other.plainPayload) &&
                plainTag.contentEquals(other.plainTag)

        override fun hashCode() = 31 * (31 * (31 * plainProtectedHeader.contentHashCode() + unprotectedHeader.hashCode()) +
                plainPayload.contentHashCode()) + plainTag.contentHashCode()

        override fun toString(): String = "CoseMac0.Raw(protectedHeader=${plainProtectedHeader.toHexString()}, " +
                "unprotectedHeader=$unprotectedHeader, payload=${plainPayload?.toHexString()}, tag=${plainTag.toHexString()})"

        companion object {
            /**
             * Parses a `COSE_Mac0`, optionally tagged with 17. Nothing references [bytes] afterwards.
             * @throws SerializationException if [bytes] are no well-formed `COSE_Mac0`
             */
            @Throws(SerializationException::class)
            operator fun invoke(bytes: ByteArray): Raw = fromCbor(CborView.parse(bytes))

            /** Parses a received `COSE_Mac0`, as `Raw(bytes)` and [CoseMac0RawSerializer] do. */
            internal fun fromCbor(message: CborView): Raw {
                val items = message.coseMessageItems(CBOR_TAG, 4, "COSE_Mac0")
                return Raw(
                    items[0].requireByteString("protected"),
                    items[1].requireHeaderMap().toCborRaw(),
                    items[2].optionalByteString("payload"),
                    items[3].requireByteString("tag"),
                )
            }
        }
    }

    companion object {
        /** The CBOR tag of a `COSE_Mac0` (RFC 9052, Section 2). */
        const val CBOR_TAG: ULong = 17uL

        /**
         * Parses [bytes] and decodes a typed view.
         * @throws SerializationException if [bytes] are no well-formed `COSE_Mac0` or do not decode, see [typed]
         */
        @Throws(SerializationException::class, UnsupportedCryptoException::class)
        inline operator fun <reified H : CoseHeader, reified P> invoke(
            bytes: ByteArray,
            // BinaryFormat, not Cbor: kotlinx has no structured CBOR, so coseCompliantSerializer is our own wrapper.
            // Deliberately this generic, so that moving to upstream CBOR later breaks nothing.
            serialFormat: BinaryFormat = coseCompliantSerializer,
        ): CoseMac0<H, P> =
            Raw(bytes).typed<H, P>(serialFormat)
    }
}

/** Decodes a [CoseMac0] view while [H] and [P] are still reified at the call site. See the non-reified overload. */
@Throws(SerializationException::class, UnsupportedCryptoException::class)
inline fun <reified H : CoseHeader, reified P> CoseMac0.Raw.typed(
    // BinaryFormat, not Cbor: kotlinx has no structured CBOR, so coseCompliantSerializer is our own wrapper.
    // Deliberately this generic, so that moving to upstream CBOR later breaks nothing.
    serialFormat: BinaryFormat = coseCompliantSerializer,
): CoseMac0<H, P> = typed(
    payloadSerializer = serialFormat.serializersModule.serializer<P>(),
    headerSerializer = serialFormat.serializersModule.serializer<H>(),
    serialFormat = serialFormat,
)

/**
 * Decodes a [CoseMac0] view using explicit payload and header serializers, retaining this raw message.
 *
 * @throws SerializationException if a header bucket is malformed or violates RFC 9052, or the header or the
 * payload does not decode
 */
@Throws(SerializationException::class, UnsupportedCryptoException::class)
fun <H : CoseHeader, P> CoseMac0.Raw.typed(
    payloadSerializer: KSerializer<P>,
    headerSerializer: KSerializer<H>,
    // BinaryFormat, not Cbor: kotlinx has no structured CBOR, so coseCompliantSerializer is our own wrapper.
    // Deliberately this generic, so that moving to upstream CBOR later breaks nothing.
    serialFormat: BinaryFormat = coseCompliantSerializer,
): CoseMac0<H, P> = CoseMac0(
    this,
    plainPayload?.toTypedPayload(payloadSerializer, serialFormat),
    CoseHeaderWrapped.fromParts(headerSerializer, plainProtectedHeader, unprotectedHeader, serialFormat),
)

/**
 * Serializes a [CoseMac0.Raw], top-level or embedded in another serializable class, as
 * [CoseMac0.Raw.encodeToByteArray] writes it (untagged), and accepts and rejects exactly what `CoseMac0.Raw(bytes)`
 * does. It works under [coseCompliantSerializer] only.
 */
object CoseMac0RawSerializer : KSerializer<CoseMac0.Raw> {
    override val descriptor = coseMessageDescriptor("at.asitplus.signum.indispensable.cosef.CoseMac0.Raw")
    override fun serialize(encoder: Encoder, value: CoseMac0.Raw) =
        encoder.encodeSerializableValue(CborRaw.InlineSerializer, value.toCborRaw(tagged = false))

    override fun deserialize(decoder: Decoder): CoseMac0.Raw =
        CoseMac0.Raw.fromCbor(decoder.decodeCurrentView())
}

/**
 * Serializes a [CoseMac0] through its raw representation, see [CoseMac0RawSerializer]. A message that does not
 * decode as a typed view fails with a [SerializationException].
 */
class CoseMac0Serializer<H : CoseHeader, P>(
    headerSerializer: KSerializer<H>,
    payloadSerializer: KSerializer<P>,
) : TransformingSerializerTemplate<CoseMac0<H, P>, CoseMac0.Raw>(
    parent = CoseMac0RawSerializer,
    serialName = "CoseMac0",
    encodeAs = { it.raw },
    decodeAs = { it.typed(payloadSerializer, headerSerializer) },
)
