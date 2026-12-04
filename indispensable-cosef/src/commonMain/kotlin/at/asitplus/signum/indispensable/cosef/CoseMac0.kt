@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.indispensable.cosef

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
 * A `COSE_Mac0` ([RFC 9052, Section 6.2](https://www.rfc-editor.org/rfc/rfc9052.html#section-6.2)) with one
 * [payload] and one MAC [tag].
 *
 * The protected and unprotected header parameters are combined into one [header]; [unprotectedLabels] identifies
 * the unprotected ones. [raw] retains the original [Raw] representation, including the bytes the tag covers.
 *
 * Decode received bytes with `CoseMac0<H, P>(bytes)` or [Raw.typed]. Create MACed values through [CoseMacCreator].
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
    val unprotectedLabels: Set<CoseHeaderLabel> get() = wrappedHeader.unprotectedLabels

    /** `true` if the payload is not part of the message (`nil` on the wire). */
    val isDetached: Boolean get() = raw.plainPayload == null

    /** The MAC tag. */
    val tag: ByteArray get() = raw.tag

    /** The `MAC_structure` the tag covers, see [Raw.macInput]. */
    fun macInput(externalAad: ByteArray = byteArrayOf(), detachedPayload: ByteArray? = null): ByteArray =
        raw.macInput(externalAad, detachedPayload)

    override fun encodeToByteArray(): ByteArray = raw.encodeToByteArray()

    override fun equals(other: Any?) = other is CoseMac0<*, *> && raw == other.raw && header == other.header &&
            (payload?.contentEqualsIfArray(other.payload) ?: (other.payload == null))

    override fun hashCode() = 31 * (31 * raw.hashCode() + header.hashCode()) + (payload?.contentHashCodeIfArray() ?: 0)

    override fun toString(): String = "CoseMac0(header=$header, unprotectedLabels=$unprotectedLabels, payload=$payload, raw=$raw)"

    /**
     * `COSE_Mac0` over-the-wire format: the protected header bytes, the unprotected header map as a [CborRaw], the
     * payload bytes (`null` if detached) and the tag.
     *
     * Parse received bytes with `Raw(bytes)` and write them with [encodeToByteArray]: both are byte-exact. When a `Raw`
     * is embedded inline in another serializable class, its serializer rebuilds the unprotected map from its items,
     * which drops CBOR tags inside it and normalizes its encoding.
     *
     * Use [typed] to decode a [CoseMac0] view.
     */
    @Serializable(with = CoseMac0RawSerializer::class)
    class Raw internal constructor(
        val plainProtectedHeader: ByteArray,
        val unprotectedHeader: CborRaw,
        val plainPayload: ByteArray?,
        val tag: ByteArray,
    ) {
        init {
            unprotectedHeader.requireHeaderMap()
        }

        /**
         * The `MAC_structure` with context `MAC0` (RFC 9052, Section 6.3), built from the received protected header
         * bytes (an empty map, `h'A0'`, as the zero-length byte string, see [COSE]). [detachedPayload] must be set
         * exactly if the payload is detached.
         */
        fun macInput(externalAad: ByteArray = byteArrayOf(), detachedPayload: ByteArray? = null): ByteArray =
            COSE.mac0StructureInput(plainProtectedHeader, externalAad, authenticationPayload(plainPayload, detachedPayload))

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
        ): CoseMac0<H, P> = CoseMac0(
            this,
            plainPayload?.toTypedPayload(payloadSerializer, serialFormat),
            CoseHeaderWrapped.fromParts(headerSerializer, plainProtectedHeader, unprotectedHeader, serialFormat),
        )

        /** Decodes a typed view while [H] and [P] are still reified at the call site. */
        @Throws(IllegalArgumentException::class, SerializationException::class)
        inline fun <reified H : CoseHeader, reified P> typed(serialFormat: Cbor = coseCompliantSerializer): CoseMac0<H, P> =
            typed(serialFormat.serializersModule.serializer<P>(), serialFormat.serializersModule.serializer<H>(), serialFormat)

        /** The untagged CBOR encoding, with the unprotected header written verbatim. */
        fun encodeToByteArray(): ByteArray = byteArrayOf(0x84.toByte()) + CborWriter.byteString(plainProtectedHeader) +
                unprotectedHeader.encoded + encodeOptionalByteString(plainPayload) + CborWriter.byteString(tag)

        override fun equals(other: Any?) = other is Raw && encodeToByteArray().contentEquals(other.encodeToByteArray())
        override fun hashCode() = encodeToByteArray().contentHashCode()
        override fun toString(): String = "CoseMac0.Raw(protectedHeader=${plainProtectedHeader.toHexString()}, " +
                "unprotectedHeader=$unprotectedHeader, payload=${plainPayload?.toHexString()}, tag=${tag.toHexString()})"

        companion object {
            /**
             * Parses a `COSE_Mac0`, optionally tagged with 17, byte-exactly.
             * @throws SerializationException if [bytes] are no well-formed `COSE_Mac0`
             */
            @Throws(SerializationException::class)
            operator fun invoke(bytes: ByteArray): Raw {
                val items = parseCoseMessage(bytes, COSE_MAC0_TAG, 4, "COSE_Mac0")
                return Raw(
                    items[0].requireByteString("protected"),
                    items[1].requireHeaderMap(),
                    items[2].optionalByteString("payload"),
                    items[3].requireByteString("tag"),
                )
            }
        }
    }

    companion object {
        /** Parses [bytes] byte-exactly and decodes a typed view. */
        @Throws(IllegalArgumentException::class, SerializationException::class)
        inline operator fun <reified H : CoseHeader, reified P> invoke(bytes: ByteArray, serialFormat: Cbor = coseCompliantSerializer): CoseMac0<H, P> =
            Raw(bytes).typed<H, P>(serialFormat)
    }
}

/** Serializes a [CoseMac0.Raw] when embedded in another serializable class; see [CoseMac0.Raw] for its limits. */
object CoseMac0RawSerializer : KSerializer<CoseMac0.Raw> {
    override val descriptor = CoseEnvelope.serializer().descriptor
    override fun serialize(encoder: Encoder, value: CoseMac0.Raw) = encoder.encodeSerializableValue(
        CoseEnvelope.serializer(),
        CoseEnvelope(value.plainProtectedHeader, value.unprotectedHeader, value.plainPayload, value.tag),
    )

    override fun deserialize(decoder: Decoder): CoseMac0.Raw = decoder.decodeSerializableValue(CoseEnvelope.serializer())
        .let { CoseMac0.Raw(it.protectedHeader, it.unprotectedHeader, it.payload, it.authentication) }
}

/** Serializes a [CoseMac0] through its raw representation. */
class CoseMac0Serializer<H : CoseHeader, P>(
    headerSerializer: KSerializer<H>,
    payloadSerializer: KSerializer<P>,
) : TransformingSerializerTemplate<CoseMac0<H, P>, CoseMac0.Raw>(
    parent = CoseMac0RawSerializer,
    serialName = "CoseMac0",
    encodeAs = { it.raw },
    decodeAs = { it.typed(payloadSerializer, headerSerializer) },
)
