@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.contentEqualsIfArray
import at.asitplus.signum.indispensable.contentHashCodeIfArray
import at.asitplus.signum.indispensable.cosef.io.CborRaw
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

    /** The signatures, in order, each decoded for the algorithm of its header (or of the body header). */
    val signatures: List<Signature> = raw.signatures.zip(signerHeaders) { signature, signerHeader ->
        COSE.getSignature(signerHeader.algorithm ?: header.algorithm, signature.plainSignature)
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
     * Parse received bytes with `Raw(bytes)` and write them with [encodeToByteArray]: a received message comes back
     * byte for byte, so a forwarded message keeps its outer tag (or its lack of one), unknown unprotected parameters,
     * indefinite lengths and every other detail of its encoding. So does its serializer, top-level or embedded in
     * another serializable class, which accepts and rejects exactly what `Raw(bytes)` does. It works under
     * [coseCompliantSerializer] only.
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
        /** The encoding this message was received in, its outer tag (if any) included; `null` if it was created. */
        internal val received: ByteArray? = null,
    ) : CoseRaw() {
        /** The signatures, in order. */
        val signatures: List<SignatureRaw> = signatures.toList()

        init {
            val _ = unprotectedHeader.requireHeaderMap()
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
         * The CBOR encoding. A received message comes back exactly as it was received: tagged if it arrived tagged,
         * indefinite lengths included. A created one is untagged, uses definite lengths around its signatures (see
         * [SignatureRaw.encodeToByteArray]) and writes the unprotected header verbatim.
         */
        override fun encodeToByteArray(): ByteArray = encoded().copyOf()

        private fun encoded(): ByteArray = received ?: (byteArrayOf(0x84.toByte()) + CborWriter.byteString(plainProtectedHeader) +
                unprotectedHeader.encoded + encodeOptionalByteString(plainPayload) +
                CborWriter.array(signatures.map { it.encodeToByteArray() }))

        override fun toCborRaw(): CborRaw = CborRaw.deserialize(encoded())

        override fun equals(other: Any?) = other is Raw && encoded().contentEquals(other.encoded())
        override fun hashCode() = encoded().contentHashCode()
        override fun toString(): String = "CoseSign.Raw(protectedHeader=${plainProtectedHeader.toHexString()}, " +
                "unprotectedHeader=$unprotectedHeader, payload=${plainPayload?.toHexString()}, signatures=$signatures)"

        companion object {
            /**
             * Parses a `COSE_Sign`, optionally tagged with 98, byte-exactly.
             * @throws SerializationException if [bytes] are no well-formed `COSE_Sign`, including one without
             * signatures
             */
            @Throws(SerializationException::class)
            operator fun invoke(bytes: ByteArray): Raw = fromCbor(CborRaw.deserialize(bytes))

            /** Parses a received `COSE_Sign`, as `Raw(bytes)` and [CoseSignRawSerializer] do. */
            internal fun fromCbor(message: CborRaw): Raw {
                val items = message.coseMessageItems(CBOR_TAG, 4, "COSE_Sign")
                val signatures = items[3]
                if (signatures.type != CborRaw.Type.ARRAY || signatures.tags.isNotEmpty())
                    throw SerializationException("COSE_Sign signatures must be an array")
                val signatureItems = signatures.items()
                // RFC 9052, Section 4.1: signatures = [+ COSE_Signature]
                if (signatureItems.isEmpty()) throw SerializationException("COSE_Sign requires at least one signature")
                return Raw(
                    items[0].requireByteString("protected"),
                    items[1].requireHeaderMap(),
                    items[2].optionalByteString("payload"),
                    signatureItems.map { SignatureRaw.fromCbor(it) },
                    message.encoded,
                )
            }
        }
    }

    /**
     * A `COSE_Signature`: the protected header bytes, the unprotected header map, and the signature bytes.
     *
     * A received signature comes back byte for byte from [encodeToByteArray]. Its serializer works under
     * [coseCompliantSerializer] only, as described for [Raw].
     */
    @Serializable(with = CoseSignatureRawSerializer::class)
    class SignatureRaw internal constructor(
        val plainProtectedHeader: ByteArray,
        val unprotectedHeader: CborRaw,
        val plainSignature: ByteArray,
        /** The encoding this signature was received in; `null` if it was created. */
        internal val received: ByteArray? = null,
    ) {
        init {
            val _ = unprotectedHeader.requireHeaderMap()
        }

        /**
         * The CBOR encoding. A received signature comes back exactly as it was received, indefinite lengths included.
         * A created one uses definite lengths and writes the unprotected header verbatim.
         */
        fun encodeToByteArray(): ByteArray = encoded().copyOf()

        private fun encoded(): ByteArray = received ?: (byteArrayOf(0x83.toByte()) + CborWriter.byteString(plainProtectedHeader) +
                unprotectedHeader.encoded + CborWriter.byteString(plainSignature))

        /** This signature as one [CborRaw], for its serializer. */
        internal fun toCborRaw(): CborRaw = CborRaw.deserialize(encoded())

        override fun equals(other: Any?) = other is SignatureRaw && encoded().contentEquals(other.encoded())
        override fun hashCode() = encoded().contentHashCode()
        override fun toString(): String = "CoseSign.SignatureRaw(protectedHeader=${plainProtectedHeader.toHexString()}, " +
                "unprotectedHeader=$unprotectedHeader, signature=${plainSignature.toHexString()})"

        internal companion object {
            /** Parses a received `COSE_Signature`, as `Raw(bytes)` and [CoseSignatureRawSerializer] do. */
            fun fromCbor(item: CborRaw): SignatureRaw {
                if (item.type != CborRaw.Type.ARRAY || item.tags.isNotEmpty()) throw SerializationException("COSE_Signature must be an array")
                val items = item.items()
                if (items.size != 3) throw SerializationException("COSE_Signature must have 3 elements")
                return SignatureRaw(
                    items[0].requireByteString("protected"),
                    items[1].requireHeaderMap(),
                    items[2].requireByteString("signature"),
                    item.encoded,
                )
            }
        }
    }

    companion object {
        /** The CBOR tag of a `COSE_Sign` (RFC 9052, Section 2). */
        const val CBOR_TAG: ULong = 98uL

        /**
         * Parses [bytes] byte-exactly and decodes a typed view.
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
 * @throws SerializationException if a header bucket is malformed or violates RFC 9052, body and signature
 * buckets share a parameter, a header or the payload does not decode, or a signature does not decode for its
 * algorithm (see [COSE.getSignature])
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
 * Serializes a [CoseSign.SignatureRaw], top-level or embedded in another serializable class, byte-exactly. It works
 * under [coseCompliantSerializer] only.
 */
object CoseSignatureRawSerializer : KSerializer<CoseSign.SignatureRaw> {
    override val descriptor = coseMessageDescriptor("at.asitplus.signum.indispensable.cosef.CoseSign.SignatureRaw")
    override fun serialize(encoder: Encoder, value: CoseSign.SignatureRaw) =
        encoder.encodeSerializableValue(CborRaw.InlineSerializer, value.toCborRaw())

    override fun deserialize(decoder: Decoder): CoseSign.SignatureRaw =
        CoseSign.SignatureRaw.fromCbor(decoder.decodeSerializableValue(CborRaw.InlineSerializer))
}

/**
 * Serializes a [CoseSign.Raw], top-level or embedded in another serializable class, byte-exactly, and accepts and
 * rejects exactly what `CoseSign.Raw(bytes)` does. It works under [coseCompliantSerializer] only.
 */
object CoseSignRawSerializer : KSerializer<CoseSign.Raw> {
    override val descriptor = coseMessageDescriptor("at.asitplus.signum.indispensable.cosef.CoseSign.Raw")
    override fun serialize(encoder: Encoder, value: CoseSign.Raw) =
        encoder.encodeSerializableValue(CborRaw.InlineSerializer, value.toCborRaw())

    override fun deserialize(decoder: Decoder): CoseSign.Raw =
        CoseSign.Raw.fromCbor(decoder.decodeSerializableValue(CborRaw.InlineSerializer))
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
