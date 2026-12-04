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
 * A `COSE_Sign` ([RFC 9052, Section 4.1](https://www.rfc-editor.org/rfc/rfc9052.html#section-4.1)) with one
 * [payload] and one or more signatures.
 *
 * The body header parameters are combined into [header], and those of each signature into the corresponding entry of
 * [signerHeaders]. Body and signature buckets must not share parameters. [raw] retains the original [Raw]
 * representation, including the bytes each signature covers.
 *
 * Decode received bytes with `CoseSign<H, S, P>(bytes)` or [Raw.typed]. Create signed values through
 * [CoseSigner.sign]. Decoding does not verify the signatures: verify each of [signatures] over the matching
 * [signatureInput].
 */
@Serializable(with = CoseSignSerializer::class)
class CoseSign<out H : CoseHeader, out S : CoseHeader, out P> internal constructor(
    override val raw: Raw,
    override val payload: P?,
    internal val wrappedHeader: CoseHeaderWrapped<H>,
    internal val wrappedSignerHeaders: List<CoseHeaderWrapped<S>>,
    /** Exact external content retained on detached creation; absent when decoding a detached message. */
    val detachedPayload: ByteArray? = null,
) : CoseTyped<CoseSign.Raw, H, P>() {

    init {
        require(wrappedSignerHeaders.size == raw.signatures.size) { "Signature headers must match the signatures" }
    }

    /** The effective body header: the union of the body's protected and unprotected bucket. */
    val header: H get() = wrappedHeader.header

    /** Labels of the parameters in the body's unprotected bucket. */
    val unprotectedLabels: Set<CoseHeaderLabel> get() = wrappedHeader.unprotectedLabels

    /** The effective header of each signature, in signature order. */
    val signerHeaders: List<S> = wrappedSignerHeaders.map { it.header }

    /** Labels of the parameters in the unprotected bucket of each signature, in signature order. */
    val signerUnprotectedLabels: List<Set<CoseHeaderLabel>> = wrappedSignerHeaders.map { it.unprotectedLabels }

    /** The signatures, in order, each decoded for the algorithm of its header (or of the body header). */
    val signatures: List<Signature> = raw.signatures.zip(signerHeaders) { signature, signerHeader ->
        COSE.getSignature(signature.plainSignature, signerHeader, header)
    }

    /** `true` if the payload is not part of the message (`nil` on the wire). */
    val isDetached: Boolean get() = raw.plainPayload == null

    /** The `Sig_structure` signature [index] covers, see [Raw.signatureInput]. */
    fun signatureInput(index: Int, externalAad: ByteArray = byteArrayOf(), detachedPayload: ByteArray? = null): ByteArray =
        raw.signatureInput(index, externalAad, detachedPayload)

    override fun encodeToByteArray(): ByteArray = raw.encodeToByteArray()

    override fun equals(other: Any?) = other is CoseSign<*, *, *> && raw == other.raw && header == other.header &&
            signerHeaders == other.signerHeaders && (payload?.contentEqualsIfArray(other.payload) ?: (other.payload == null))

    override fun hashCode() = 31 * (31 * (31 * raw.hashCode() + header.hashCode()) + signerHeaders.hashCode()) +
            (payload?.contentHashCodeIfArray() ?: 0)

    override fun toString(): String = "CoseSign(header=$header, signerHeaders=$signerHeaders, payload=$payload, raw=$raw)"

    /**
     * `COSE_Sign` over-the-wire format: the body's protected header bytes and unprotected header map, the payload bytes
     * (`null` if detached), and the signatures.
     *
     * Parse received bytes with `Raw(bytes)` and write them with [encodeToByteArray]: both are byte-exact. When a `Raw`
     * is embedded inline in another serializable class, its serializer rebuilds the unprotected maps from their items,
     * which drops CBOR tags inside them and normalizes their encoding.
     *
     * Use [typed] to decode a [CoseSign] view.
     */
    @Serializable(with = CoseSignRawSerializer::class)
    class Raw internal constructor(
        val plainProtectedHeader: ByteArray,
        val unprotectedHeader: CborRaw,
        val plainPayload: ByteArray?,
        signatures: List<SignatureRaw>,
    ) {
        /** The signatures, in order. */
        val signatures: List<SignatureRaw> = signatures.toList()

        init {
            unprotectedHeader.requireHeaderMap()
            require(this.signatures.isNotEmpty()) { "COSE_Sign requires at least one signature" }
        }

        /**
         * The `Sig_structure` with context `Signature` (RFC 9052, Section 4.4) for signature [index], built from the
         * received protected header bytes of the body and of the signature (an empty map, `h'A0'`, as the zero-length
         * byte string, see [COSE]). [detachedPayload] must be set exactly if the payload is detached.
         */
        fun signatureInput(index: Int, externalAad: ByteArray = byteArrayOf(), detachedPayload: ByteArray? = null): ByteArray =
            COSE.signStructureInput(plainProtectedHeader, signatures[index].plainProtectedHeader, externalAad,
                authenticationPayload(plainPayload, detachedPayload))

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

        /** Decodes a typed view using explicit serializers, retaining this raw message. */
        @Throws(IllegalArgumentException::class, SerializationException::class)
        fun <H : CoseHeader, S : CoseHeader, P> typed(
            payloadSerializer: KSerializer<P>,
            headerSerializer: KSerializer<H>,
            signerHeaderSerializer: KSerializer<S>,
            serialFormat: Cbor = coseCompliantSerializer,
        ): CoseSign<H, S, P> {
            val body = CoseHeaderWrapped.fromParts(headerSerializer, plainProtectedHeader, unprotectedHeader, serialFormat)
            val signers = signatures.map {
                CoseHeaderWrapped.fromParts(signerHeaderSerializer, it.plainProtectedHeader, it.unprotectedHeader, serialFormat)
                    .also { signer -> requireDisjoint(body, signer) }
            }
            return CoseSign(this, plainPayload?.toTypedPayload(payloadSerializer, serialFormat), body, signers)
        }

        /** Decodes a typed view while [H], [S] and [P] are still reified at the call site. */
        @Throws(IllegalArgumentException::class, SerializationException::class)
        inline fun <reified H : CoseHeader, reified S : CoseHeader, reified P> typed(serialFormat: Cbor = coseCompliantSerializer): CoseSign<H, S, P> =
            typed(
                serialFormat.serializersModule.serializer<P>(),
                serialFormat.serializersModule.serializer<H>(),
                serialFormat.serializersModule.serializer<S>(),
                serialFormat,
            )

        /** The untagged CBOR encoding, with the unprotected headers written verbatim. */
        fun encodeToByteArray(): ByteArray = byteArrayOf(0x84.toByte()) + CborWriter.byteString(plainProtectedHeader) +
                unprotectedHeader.encoded + encodeOptionalByteString(plainPayload) +
                CborWriter.array(signatures.map { it.encodeToByteArray() })

        override fun equals(other: Any?) = other is Raw && encodeToByteArray().contentEquals(other.encodeToByteArray())
        override fun hashCode() = encodeToByteArray().contentHashCode()
        override fun toString(): String = "CoseSign.Raw(protectedHeader=${plainProtectedHeader.toHexString()}, " +
                "unprotectedHeader=$unprotectedHeader, payload=${plainPayload?.toHexString()}, signatures=$signatures)"

        companion object {
            /**
             * Parses a `COSE_Sign`, optionally tagged with 98, byte-exactly.
             * @throws SerializationException if [bytes] are no well-formed `COSE_Sign`
             */
            @Throws(SerializationException::class)
            operator fun invoke(bytes: ByteArray): Raw {
                val items = parseCoseMessage(bytes, COSE_SIGN_TAG, 4, "COSE_Sign")
                val signatures = items[3]
                if (signatures.type != CborRaw.Type.ARRAY || signatures.tags.isNotEmpty())
                    throw SerializationException("COSE_Sign signatures must be an array")
                return Raw(
                    items[0].requireByteString("protected"),
                    items[1].requireHeaderMap(),
                    items[2].optionalByteString("payload"),
                    signatures.items().map { SignatureRaw.fromCbor(it) },
                )
            }
        }
    }

    /** A `COSE_Signature`: the protected header bytes, the unprotected header map, and the signature bytes. */
    @Serializable(with = CoseSignatureRawSerializer::class)
    class SignatureRaw internal constructor(
        val plainProtectedHeader: ByteArray,
        val unprotectedHeader: CborRaw,
        val plainSignature: ByteArray,
    ) {
        init {
            unprotectedHeader.requireHeaderMap()
        }

        /** The untagged CBOR encoding, with the unprotected header written verbatim. */
        fun encodeToByteArray(): ByteArray = byteArrayOf(0x83.toByte()) + CborWriter.byteString(plainProtectedHeader) +
                unprotectedHeader.encoded + CborWriter.byteString(plainSignature)

        override fun equals(other: Any?) = other is SignatureRaw && encodeToByteArray().contentEquals(other.encodeToByteArray())
        override fun hashCode() = encodeToByteArray().contentHashCode()
        override fun toString(): String = "CoseSign.SignatureRaw(protectedHeader=${plainProtectedHeader.toHexString()}, " +
                "unprotectedHeader=$unprotectedHeader, signature=${plainSignature.toHexString()})"

        internal companion object {
            fun fromCbor(item: CborRaw): SignatureRaw {
                if (item.type != CborRaw.Type.ARRAY || item.tags.isNotEmpty()) throw SerializationException("COSE_Signature must be an array")
                val items = item.items()
                if (items.size != 3) throw SerializationException("COSE_Signature must have 3 elements")
                return SignatureRaw(
                    items[0].requireByteString("protected"),
                    items[1].requireHeaderMap(),
                    items[2].requireByteString("signature"),
                )
            }
        }
    }

    companion object {
        /** Parses [bytes] byte-exactly and decodes a typed view. */
        @Throws(IllegalArgumentException::class, SerializationException::class)
        inline operator fun <reified H : CoseHeader, reified S : CoseHeader, reified P> invoke(
            bytes: ByteArray,
            serialFormat: Cbor = coseCompliantSerializer,
        ): CoseSign<H, S, P> = Raw(bytes).typed<H, S, P>(serialFormat)
    }
}

/** Serializes a [CoseSign.SignatureRaw] when embedded in another serializable class; see [CoseSign.Raw] for its limits. */
object CoseSignatureRawSerializer : KSerializer<CoseSign.SignatureRaw> {
    override val descriptor = CoseSignatureEnvelope.serializer().descriptor
    override fun serialize(encoder: Encoder, value: CoseSign.SignatureRaw) = encoder.encodeSerializableValue(
        CoseSignatureEnvelope.serializer(), value.toEnvelope(),
    )

    override fun deserialize(decoder: Decoder): CoseSign.SignatureRaw =
        decoder.decodeSerializableValue(CoseSignatureEnvelope.serializer()).toSignatureRaw()
}

private fun CoseSign.SignatureRaw.toEnvelope() = CoseSignatureEnvelope(plainProtectedHeader, unprotectedHeader, plainSignature)
private fun CoseSignatureEnvelope.toSignatureRaw() = CoseSign.SignatureRaw(protectedHeader, unprotectedHeader, signature)

/** Serializes a [CoseSign.Raw] when embedded in another serializable class; see [CoseSign.Raw] for its limits. */
object CoseSignRawSerializer : KSerializer<CoseSign.Raw> {
    override val descriptor = CoseSignEnvelope.serializer().descriptor
    override fun serialize(encoder: Encoder, value: CoseSign.Raw) = encoder.encodeSerializableValue(
        CoseSignEnvelope.serializer(),
        CoseSignEnvelope(value.plainProtectedHeader, value.unprotectedHeader, value.plainPayload, value.signatures.map { it.toEnvelope() }),
    )

    override fun deserialize(decoder: Decoder): CoseSign.Raw = decoder.decodeSerializableValue(CoseSignEnvelope.serializer())
        .let { CoseSign.Raw(it.protectedHeader, it.unprotectedHeader, it.payload, it.signatures.map { s -> s.toSignatureRaw() }) }
}

/** Serializes a [CoseSign] through its raw representation. */
class CoseSignSerializer<H : CoseHeader, S : CoseHeader, P>(
    headerSerializer: KSerializer<H>,
    signerHeaderSerializer: KSerializer<S>,
    payloadSerializer: KSerializer<P>,
) : TransformingSerializerTemplate<CoseSign<H, S, P>, CoseSign.Raw>(
    parent = CoseSignRawSerializer,
    serialName = "CoseSign",
    encodeAs = { it.raw },
    decodeAs = { it.typed(payloadSerializer, headerSerializer, signerHeaderSerializer) },
)
