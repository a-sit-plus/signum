package at.asitplus.signum.indispensable.josef

import kotlinx.serialization.SerializationException
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.contentEqualsIfArray
import at.asitplus.signum.indispensable.io.ByteArrayBase64UrlNoPaddingSerializer
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.Transient
import kotlinx.serialization.json.Json
import kotlinx.serialization.serializer

/**
 * A JWS with one shared [payload] and one or more signatures, each with its own JOSE header.
 *
 * This is the decoded form of General JSON Serialization. The payload is decoded as [P], and each signature's
 * protected and unprotected header parameters are combined into an [H]. [raw] retains the original [Raw]
 * representation, including the bytes used to construct each signature's signing input.
 *
 * Entries at the same index in [headers], [unprotectedHeaderMembers], and [signatures] describe the same signature,
 * in the order of [Raw.signatureElements]. [toFlattened] produces one [JwsFlattened] view per signature.
 *
 * Create signed values through [JwsSigner]. Decode a received [Raw] with [Raw.typed], or combine raw flattened
 * JWS values with
 * `JwsGeneral<H, P>(flattenedValues)`. Combining values requires identical payload bytes.
 *
 * Decoding does not verify signatures. To verify signature `i`, use [signatures] at index `i` and [signatureInputs] at the same index.
 */
@ConsistentCopyVisibility
data class JwsGeneral<out H : JwsHeader, out P> private constructor(
    override val raw: Raw,
    override val payload: P,
    internal val signatureViews: List<Pair<JwsHeaderWrapped<H>, Signature>>,
) : JwsTyped<JwsGeneral.Raw, H, P>() {

    internal val wrappedHeaders = signatureViews.map { it.first }
    val headers = signatureViews.map { it.first.header }
    val unprotectedHeaderMembers = signatureViews.map { it.first.unprotectedHeaderMembers }
    val signatures = signatureViews.map { it.second }
    val signatureInputs = raw.signatureInputs

    init {
        require(signatureViews.size == raw.signatureElements.size) {
            "Signature views must match the number of wire signature elements"
        }
        require(signatureViews.indices.all { index ->
            signatureViews[index].second.joseBytes.contentEquals(raw.signatureElements[index].plainSignature)
        }) {
            "Signature views must match the wire signature bytes in order"
        }
    }

    /**
     * General JSON JWS over-the-wire format.
     *
     * The JSON object has one base64url-encoded `payload` member and a non-empty `signatures` array.
     * Each [SignatureElement] contains a signature and its optional protected and unprotected header fragments.
     * Every signature uses the same [plainPayload] bytes.
     *
     * Byte arrays contain decoded data. JSON serialization applies base64url encoding to the payload,
     * protected headers, and signatures; callers should not pre-encode them.
     *
     * Use [typed] to decode a [JwsGeneral] view.
     *
     * @constructor Kept private so construction and generated `copy()` cannot bypass the signature-list snapshot.
     */
    @ConsistentCopyVisibility
    @Serializable
    data class Raw private constructor(
        @Serializable(ByteArrayBase64UrlNoPaddingSerializer::class)
        @SerialName(SerialNames.PAYLOAD)
        override val plainPayload: ByteArray,
        @Serializable
        @SerialName(SerialNames.SIGNATURES)
        val signatureElements: List<SignatureElement>
    ) : JwsRaw() {

        init {
            // A SerializationException (an IllegalArgumentException), so that decoding fails with the decoding type.
            if (signatureElements.isEmpty()) throw SerializationException("At least one signature is required")
        }

        /**
         * The JWS signing input of each signature, by index. Each input is built when it is read, not on decoding,
         * so a JWS with many signatures over a large payload does not allocate a copy of the payload per signature
         * up front. Read the index you verify.
         */
        @Transient
        val signatureInputs: List<ByteArray> = object : AbstractList<ByteArray>() {
            override val size: Int get() = signatureElements.size
            override fun get(index: Int): ByteArray =
                getSignatureInput(signatureElements[index].plainProtectedHeader, plainPayload)
        }

        /**
         * Returns a new [Raw] with one additional signature over the same payload.
         */
        fun appendSignature(jwsFlattened: JwsFlattened.Raw): Raw {
            require(plainPayload.contentEqualsIfArray(jwsFlattened.plainPayload)) {
                "Additional signed JWS payload must match existing payload"
            }

            return copy(
                signatureElements = signatureElements + SignatureElement(
                    plainSignature = jwsFlattened.plainSignature,
                    unprotectedHeader = jwsFlattened.unprotectedHeader,
                    plainProtectedHeader = jwsFlattened.plainProtectedHeader,
                )
            )
        }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other == null || this::class != other::class) return false

            other as Raw

            if (!plainPayload.contentEquals(other.plainPayload)) return false
            if (signatureElements != other.signatureElements) return false

            return true
        }

        override fun hashCode(): Int {
            var result = plainPayload.contentHashCode()
            result = 31 * result + signatureElements.hashCode()
            return result
        }

        companion object {
            /** Copies [signatureElements] so later caller mutations cannot change the signatures or their signing inputs. */
            internal operator fun invoke(
                plainPayload: ByteArray,
                signatureElements: List<SignatureElement>,
            ): Raw = Raw(plainPayload, buildList { addAll(signatureElements) })
        }
    }

    companion object {
        /** Copies [signatureViews] so later caller mutations cannot invalidate cached projections or wire alignment. */
        internal operator fun <H : JwsHeader, P> invoke(
            jws: Raw,
            payload: P,
            signatureViews: List<Pair<JwsHeaderWrapped<H>, Signature>>,
        ): JwsGeneral<H, P> = JwsGeneral(jws, payload, buildList { addAll(signatureViews) })

        /** Combines raw flattened signatures over one payload and decodes a typed general view. */
        inline operator fun <reified H : JwsHeader, reified P> invoke(
            jwsFlattened: List<JwsFlattened.Raw>,
            serialFormat: Json = joseCompliantSerializer,
        ): JwsGeneral<H, P> = jwsFlattened.toGeneral().typed<H, P>(serialFormat)
    }
}

/** Decodes a [JwsGeneral] view while retaining this raw general representation and its signature order. */
inline fun <reified H : JwsHeader, reified P> JwsGeneral.Raw.typed(
    serialFormat: Json = joseCompliantSerializer,
): JwsGeneral<H, P> = typed(
    payloadSerializer = serialFormat.serializersModule.serializer<P>(),
    headerSerializer = serialFormat.serializersModule.serializer<H>(),
    serialFormat = serialFormat,
)

/** Decodes a typed view using explicit payload and header serializers, retaining the original wire object. */
fun <H : JwsHeader, P> JwsGeneral.Raw.typed(
    payloadSerializer: KSerializer<P>,
    headerSerializer: KSerializer<H>,
    serialFormat: Json = joseCompliantSerializer,
): JwsGeneral<H, P> = joseDecodingStep("JWS") {
    val payload = getPayload(payloadSerializer, serialFormat)
    val signatureViews = signatureElements.map { element ->
        val wrappedHeader = JwsHeaderWrapped.fromParts(
            serializer = headerSerializer,
            protectedHeader = element.plainProtectedHeader,
            unprotectedHeader = element.unprotectedHeader,
            serialFormat = serialFormat,
        )
        wrappedHeader to JwsRaw.getSignature(wrappedHeader.header.algorithm, element.plainSignature)
    }
    JwsGeneral(this, payload, signatureViews)
}

/** Expands into [JwsFlattened] views in signature order, retaining the decoded payload and headers. */
fun <H : JwsHeader, P> JwsGeneral<H, P>.toFlattened() =
    raw.toFlattened().zip(signatureViews) { flattened, (wrappedHeader, signature) ->
        JwsFlattened(flattened, payload, wrappedHeader, signature)
    }

/**
 * Expands a raw general JWS into one [JwsFlattened.Raw] per signature, retaining wire order and signed bytes.
 */
fun JwsGeneral.Raw.toFlattened(): List<JwsFlattened.Raw> =
    signatureElements.map {
        JwsFlattened.Raw(
            plainProtectedHeader = it.plainProtectedHeader,
            unprotectedHeader = it.unprotectedHeader,
            plainPayload = this.plainPayload,
            plainSignature = it.plainSignature
        )
    }
