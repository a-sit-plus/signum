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
 * A `COSE_Sign` ([RFC 9052, Section 4.1](https://www.rfc-editor.org/rfc/rfc9052.html#section-4.1)) with one
 * [payload] and one or more signatures.
 *
 * The body header parameters are combined into [header], and those of each signature into the corresponding entry of
 * [signerHeaders]. [raw] retains the original [Raw]
 * representation, including the bytes each signature covers.
 *
 * Decode received bytes with `CoseSign<H, S, P>(bytes)` or [typed]. Create signed values through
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
    val unprotectedLabels: Set<CoseIdentifier> get() = wrappedHeader.unprotectedLabels

    /** The effective header of each signature, in signature order. */
    val signerHeaders: List<S> = wrappedSignerHeaders.map { it.header }

    /** Labels of the parameters in the unprotected bucket of each signature, in signature order. */
    val signerUnprotectedLabels: List<Set<CoseIdentifier>> = wrappedSignerHeaders.map { it.unprotectedLabels }

    /**
     * The signatures, in order, each decoded for the algorithm of its header, or else of the body's protected bucket.
     * An algorithm in the body's unprotected bucket is not authenticated by any signature, so it is never used.
     */
    val signatures: List<Signature> = raw.signatures.zip(signerHeaders) { signature, signerHeader ->
        COSE.getSignature(
            signerHeader.algorithm ?: header.algorithm.takeIf { ALG in wrappedHeader.protectedLabels },
            signature.plainSignature,
        )
    }

    /** `true` if the payload is not part of the message (`nil` on the wire). */
    val isDetached: Boolean get() = raw.plainPayload == null

    /** The `Sig_structure` signature [index] covers, see [Raw.signatureInput]. */
    fun signatureInput(index: Int, externalAad: ByteArray = byteArrayOf(), detachedPayload: ByteArray? = null): ByteArray =
        raw.signatureInput(index, externalAad, detachedPayload)

    override fun equals(other: Any?) = other is CoseSign<*, *, *> && raw == other.raw && header == other.header &&
            signerHeaders == other.signerHeaders && (payload?.contentEqualsIfArray(other.payload) ?: (other.payload == null))

    override fun hashCode() = 31 * (31 * (31 * raw.hashCode() + header.hashCode()) + signerHeaders.hashCode()) +
            (payload?.contentHashCodeIfArray() ?: 0)

    /**
     * `COSE_Sign` over-the-wire format: the body's protected header bytes and unprotected header map, the payload bytes
     * (`null` if detached), and the signatures.
     *
     * Parse received bytes with `Raw(bytes)` and write them with [encodeToByteArray]. What the signatures cover stays
     * verbatim: the protected header bytes of the body and of every signature, the payload and the signature bytes.
     * Everything else round-trips to an equal message: the unprotected headers are written as received, the arrays
     * with definite lengths, and the outer tag only if you ask for it. To forward a message byte-exactly, send the
     * bytes you received. The serializer, top-level or embedded in another serializable class, accepts and rejects
     * exactly what `Raw(bytes)` does. It works under [coseCompliantSerializer] only.
     *
     * A `COSE_Sign` carries at least one signature (RFC 9052, Section 4.1); decoding rejects an empty `signatures`
     * array.
     *
     * Use [typed] to decode a [CoseSign] view.
     */
    @Serializable(with = CoseSignRawSerializer::class)
    class Raw internal constructor(
        override val plainProtectedHeader: ByteArray,
        override val unprotectedHeader: CborRaw,
        override val plainPayload: ByteArray?,
        signatures: List<SignatureRaw>,
    ) : CoseRaw() {
        /** The signatures, in order. */
        val signatures: List<SignatureRaw> = signatures.toList()

        init {
            val _ = unprotectedHeader.view.requireHeaderMap()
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

        override fun encodeToByteArray(tagged: Boolean): ByteArray = encodeCoseMessage(
            CBOR_TAG, tagged, listOf(
                CborWriter.byteString(plainProtectedHeader),
                unprotectedHeader.encoded,
                encodeOptionalByteString(plainPayload),
                CborWriter.array(signatures.map { it.encodeToByteArray() }),
            )
        )

        override fun toCborRaw(tagged: Boolean): CborRaw = CborRaw.wrapFresh(encodeToByteArray(tagged))

        override fun equals(other: Any?) = other is Raw &&
                plainProtectedHeader.contentEquals(other.plainProtectedHeader) &&
                unprotectedHeader == other.unprotectedHeader &&
                plainPayload.contentEquals(other.plainPayload) &&
                signatures == other.signatures

        override fun hashCode() = 31 * (31 * (31 * plainProtectedHeader.contentHashCode() + unprotectedHeader.hashCode()) +
                plainPayload.contentHashCode()) + signatures.hashCode()

        override fun toString(): String = "CoseSign.Raw(protectedHeader=${plainProtectedHeader.toHexString()}, " +
                "unprotectedHeader=$unprotectedHeader, payload=${plainPayload?.toHexString()}, signatures=$signatures)"

        companion object {
            /**
             * Parses a `COSE_Sign`, optionally tagged with 98. Nothing references [bytes] afterwards.
             * @throws SerializationException if [bytes] are no well-formed `COSE_Sign`, including one without
             * signatures
             */
            @Throws(SerializationException::class)
            operator fun invoke(bytes: ByteArray): Raw = fromCbor(CborView.parse(bytes))

            /** Parses a received `COSE_Sign`, as `Raw(bytes)` and [CoseSignRawSerializer] do. */
            internal fun fromCbor(message: CborView): Raw {
                val items = message.coseMessageItems(CBOR_TAG, 4, "COSE_Sign")
                val signatures = items[3]
                if (signatures.type != CborRaw.Type.ARRAY || signatures.tags.isNotEmpty())
                    throw SerializationException("COSE_Sign signatures must be an array")
                val signatureItems = signatures.items()
                // RFC 9052, Section 4.1: signatures = [+ COSE_Signature]
                if (signatureItems.isEmpty()) throw SerializationException("COSE_Sign requires at least one signature")
                return Raw(
                    items[0].requireByteString("protected"),
                    items[1].requireHeaderMap().toCborRaw(),
                    items[2].optionalByteString("payload"),
                    signatureItems.map { SignatureRaw.fromCbor(it) },
                )
            }
        }
    }

    /**
     * A `COSE_Signature`: the protected header bytes, the unprotected header map, and the signature bytes.
     *
     * The protected header bytes and the signature stay verbatim; the rest round-trips to an equal signature, as
     * described for [Raw]. Its serializer works under [coseCompliantSerializer] only.
     */
    @Serializable(with = CoseSignatureRawSerializer::class)
    class SignatureRaw internal constructor(
        val plainProtectedHeader: ByteArray,
        val unprotectedHeader: CborRaw,
        val plainSignature: ByteArray,
    ) {
        init {
            val _ = unprotectedHeader.view.requireHeaderMap()
        }

        /**
         * The CBOR encoding: a definite-length array of the protected header bytes, the unprotected header as
         * received, and the signature bytes. A `COSE_Signature` is never tagged.
         */
        fun encodeToByteArray(): ByteArray = CborWriter.array(
            listOf(
                CborWriter.byteString(plainProtectedHeader),
                unprotectedHeader.encoded,
                CborWriter.byteString(plainSignature),
            )
        )

        /** This signature as one [CborRaw], for its serializer. */
        internal fun toCborRaw(): CborRaw = CborRaw.wrapFresh(encodeToByteArray())

        override fun equals(other: Any?) = other is SignatureRaw &&
                plainProtectedHeader.contentEquals(other.plainProtectedHeader) &&
                unprotectedHeader == other.unprotectedHeader &&
                plainSignature.contentEquals(other.plainSignature)

        override fun hashCode() = 31 * (31 * plainProtectedHeader.contentHashCode() + unprotectedHeader.hashCode()) +
                plainSignature.contentHashCode()

        override fun toString(): String = "CoseSign.SignatureRaw(protectedHeader=${plainProtectedHeader.toHexString()}, " +
                "unprotectedHeader=$unprotectedHeader, signature=${plainSignature.toHexString()})"

        internal companion object {
            /** Parses a received `COSE_Signature`, as `Raw(bytes)` and [CoseSignatureRawSerializer] do. */
            fun fromCbor(item: CborView): SignatureRaw {
                if (item.type != CborRaw.Type.ARRAY || item.tags.isNotEmpty()) throw SerializationException("COSE_Signature must be an array")
                val items = item.items()
                if (items.size != 3) throw SerializationException("COSE_Signature must have 3 elements")
                return SignatureRaw(
                    items[0].requireByteString("protected"),
                    items[1].requireHeaderMap().toCborRaw(),
                    items[2].requireByteString("signature"),
                )
            }
        }
    }

    companion object {
        /** The CBOR tag of a `COSE_Sign` (RFC 9052, Section 2). */
        const val CBOR_TAG: ULong = 98uL

        /**
         * Parses [bytes] and decodes a typed view.
         * @throws SerializationException if [bytes] are no well-formed `COSE_Sign` or do not decode, see [typed]
         */
        @Throws(SerializationException::class, UnsupportedCryptoException::class)
        inline operator fun <reified H : CoseHeader, reified S : CoseHeader, reified P> invoke(
            bytes: ByteArray,
            // BinaryFormat, not Cbor: kotlinx has no structured CBOR, so coseCompliantSerializer is our own wrapper.
            // Deliberately this generic, so that moving to upstream CBOR later breaks nothing.
            serialFormat: BinaryFormat = coseCompliantSerializer,
        ): CoseSign<H, S, P> = Raw(bytes).typed<H, S, P>(serialFormat)
    }
}

/** Decodes a [CoseSign] view while [H], [S] and [P] are still reified at the call site. See the non-reified overload. */
@Throws(SerializationException::class, UnsupportedCryptoException::class)
inline fun <reified H : CoseHeader, reified S : CoseHeader, reified P> CoseSign.Raw.typed(
    // BinaryFormat, not Cbor: kotlinx has no structured CBOR, so coseCompliantSerializer is our own wrapper.
    // Deliberately this generic, so that moving to upstream CBOR later breaks nothing.
    serialFormat: BinaryFormat = coseCompliantSerializer,
): CoseSign<H, S, P> = typed(
    payloadSerializer = serialFormat.serializersModule.serializer<P>(),
    headerSerializer = serialFormat.serializersModule.serializer<H>(),
    signerHeaderSerializer = serialFormat.serializersModule.serializer<S>(),
    serialFormat = serialFormat,
)

/**
 * Decodes a [CoseSign] view using explicit serializers, retaining this raw message.
 *
 * Body and signatures are separate layers (RFC 9052 Section 3), so a parameter may occur on both; each layer's
 * buckets are checked on their own. A signature without `alg` takes the `alg` of the body's protected bucket, never one
 * from the body's unprotected bucket, which no signature covers.
 *
 * @throws SerializationException if a header bucket is malformed or violates RFC 9052, a header or the payload does
 * not decode, or a signature does not decode for its algorithm (see [COSE.getSignature])
 */
@Throws(SerializationException::class, UnsupportedCryptoException::class)
fun <H : CoseHeader, S : CoseHeader, P> CoseSign.Raw.typed(
    payloadSerializer: KSerializer<P>,
    headerSerializer: KSerializer<H>,
    signerHeaderSerializer: KSerializer<S>,
    // BinaryFormat, not Cbor: kotlinx has no structured CBOR, so coseCompliantSerializer is our own wrapper.
    // Deliberately this generic, so that moving to upstream CBOR later breaks nothing.
    serialFormat: BinaryFormat = coseCompliantSerializer,
): CoseSign<H, S, P> {
    val body = CoseHeaderWrapped.fromParts(headerSerializer, plainProtectedHeader, unprotectedHeader, serialFormat)
    val signers = signatures.map {
        CoseHeaderWrapped.fromParts(signerHeaderSerializer, it.plainProtectedHeader, it.unprotectedHeader, serialFormat)
    }
    return CoseSign(this, plainPayload?.toTypedPayload(payloadSerializer, serialFormat), body, signers)
}

/**
 * Serializes a [CoseSign.SignatureRaw], top-level or embedded in another serializable class, as
 * [CoseSign.SignatureRaw.encodeToByteArray] writes it. It works under [coseCompliantSerializer] only.
 */
object CoseSignatureRawSerializer : KSerializer<CoseSign.SignatureRaw> {
    override val descriptor = coseMessageDescriptor("at.asitplus.signum.indispensable.cosef.CoseSign.SignatureRaw")
    override fun serialize(encoder: Encoder, value: CoseSign.SignatureRaw) =
        encoder.encodeSerializableValue(CborRaw.InlineSerializer, value.toCborRaw())

    override fun deserialize(decoder: Decoder): CoseSign.SignatureRaw =
        CoseSign.SignatureRaw.fromCbor(decoder.decodeCurrentView())
}

/**
 * Serializes a [CoseSign.Raw], top-level or embedded in another serializable class, as
 * [CoseSign.Raw.encodeToByteArray] writes it (untagged), and accepts and rejects exactly what `CoseSign.Raw(bytes)`
 * does. It works under [coseCompliantSerializer] only.
 */
object CoseSignRawSerializer : KSerializer<CoseSign.Raw> {
    override val descriptor = coseMessageDescriptor("at.asitplus.signum.indispensable.cosef.CoseSign.Raw")
    override fun serialize(encoder: Encoder, value: CoseSign.Raw) =
        encoder.encodeSerializableValue(CborRaw.InlineSerializer, value.toCborRaw(tagged = false))

    override fun deserialize(decoder: Decoder): CoseSign.Raw =
        CoseSign.Raw.fromCbor(decoder.decodeCurrentView())
}

/**
 * Serializes a [CoseSign] through its raw representation, see [CoseSignRawSerializer]. A message that does not decode
 * as a typed view fails with a [SerializationException].
 */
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
