package at.asitplus.signum.indispensable.josef

import kotlinx.serialization.SerializationException
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.UnsupportedCryptoException
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.*
import kotlinx.serialization.descriptors.PolymorphicKind
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.descriptors.buildSerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonEncoder
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive


/**
 * Retained wire bytes for all JWS formats: [JwsCompact.Raw], [JwsFlattened.Raw], and [JwsGeneral.Raw].
 *
 * Use the corresponding [JwsTyped] view to decode the payload, headers, and signatures.
 */
@Serializable(with = JwsRaw.JwsSerializer::class)
sealed class JwsRaw {
    /**
     * Raw payload bytes.
     *
     * JWS serializers and signature-input construction base64url-encode these bytes where required.
     * Callers should not pre-encode the payload.
     */
    abstract val plainPayload: ByteArray

    /**
     * According to [JWS RFC 7515](https://www.rfc-editor.org/info/rfc7515/#section-2) the payload may be any sequence
     * of octets
     */
    @Throws(Throwable::class)
    fun <P> getPayload(
        serializer: KSerializer<P>,
        payloadFormat: SerialFormat = joseCompliantSerializer
    ): P =
        when (payloadFormat) {
            is StringFormat -> payloadFormat.decodeFromString(serializer, plainPayload.decodeUtf8())
            is BinaryFormat -> payloadFormat.decodeFromByteArray(serializer, plainPayload)
            else -> throw NotImplementedError("Unknown serial format $payloadFormat")
        }

    /**
     * Find correct serializer at compile time. According to [JWS RFC 7515](https://www.rfc-editor.org/info/rfc7515/#section-2) the payload may be any sequence
     * of octets
     */
    @Throws(Throwable::class)
    inline fun <reified P> getPayload(payloadFormat: SerialFormat = joseCompliantSerializer): P =
        getPayload(payloadFormat.serializersModule.serializer(), payloadFormat)

    object SerialNames {
        const val PROTECTED = "protected"
        const val HEADER = "header"
        const val SIGNATURE = "signature"
        const val SIGNATURES = "signatures"
        const val PAYLOAD = "payload"

        /* Shapes */
        const val COMPACT = "compact"
        const val FLATTENED = "flattened"
        const val GENERAL = "general"

    }

    companion object {
        /**
         * Decodes the JWS signature bytes [plainSignature] for [algorithm] through the registered
         * [JwsSignatureAlgorithmProvider]s. The result retains a [JwsSignatureValue] of the bytes as its source.
         *
         * @throws SerializationException if [algorithm] is not a signature algorithm (e.g. a MAC), or if no provider
         * decodes the bytes (e.g. a wrong-length or DER-encoded ECDSA signature)
         */
        @Throws(SerializationException::class)
        fun getSignature(algorithm: JwsAlgorithm, plainSignature: ByteArray): Signature {
            if (algorithm !is JwsAlgorithm.Signature)
                throw SerializationException("Unsupported algorithm for JWS signature element: $algorithm")
            return try {
                decodeJwsSignature(algorithm.algorithm, JwsSignatureValue(plainSignature))
            } catch (e: UnsupportedCryptoException) {
                throw SerializationException("Invalid JWS signature for ${algorithm.identifier}: ${e.message}", e)
            }
        }

        fun getEncodedProtectedHeader(protectedHeader: ByteArray?): String =
            protectedHeader?.encodeToString(Base64UrlStrict).orEmpty()

        /**
         * Builds the [RFC 7515 Section 5.1](https://www.rfc-editor.org/rfc/rfc7515.html#section-5.1) signing input:
         * `ASCII(BASE64URL(UTF8(protected header)) || '.' || BASE64URL(payload))`.
         *
         * Both encodings use unpadded base64url. [protectedHeader] contains the serialized UTF-8 header bytes;
         * [payload] contains plain payload bytes. An absent protected header contributes an empty segment.
         */
        fun getSignatureInput(protectedHeader: ByteArray?, payload: ByteArray) =
            "${getEncodedProtectedHeader(protectedHeader)}.${payload.encodeToString(Base64UrlStrict)}".encodeToByteArray()
    }

    object JwsSerializer : KSerializer<JwsRaw> {
        @OptIn(InternalSerializationApi::class)
        override val descriptor: SerialDescriptor = buildSerialDescriptor("JWS", PolymorphicKind.SEALED) {
            element(SerialNames.COMPACT, JwsCompactRawStringSerializer.descriptor)
            element(SerialNames.FLATTENED, JwsFlattened.Raw.serializer().descriptor)
            element(SerialNames.GENERAL, JwsGeneral.Raw.serializer().descriptor)
        }

        override fun serialize(
            encoder: Encoder,
            value: JwsRaw
        ) {
            require(encoder is JsonEncoder) { "JWS serialization requires a JsonDecoder" }
            when (value) {
                is JwsCompact.Raw -> encoder.encodeSerializableValue(JwsCompactRawStringSerializer, value)
                is JwsFlattened.Raw -> encoder.encodeSerializableValue(JwsFlattened.Raw.serializer(), value)
                is JwsGeneral.Raw -> encoder.encodeSerializableValue(JwsGeneral.Raw.serializer(), value)
            }
        }

        override fun deserialize(decoder: Decoder): JwsRaw {
            require(decoder is JsonDecoder) { "JWS deserialization requires a JsonDecoder" }

            return when (val jsonElement = decoder.decodeJsonElement()) {
                is JsonPrimitive -> decoder.json.decodeFromJsonElement(JwsCompactRawStringSerializer, jsonElement)
                is JsonObject -> {
                    val hasGeneralSignatures = SerialNames.SIGNATURES in jsonElement
                    val hasFlattenedSignature = SerialNames.SIGNATURE in jsonElement

                    when {
                        hasGeneralSignatures && hasFlattenedSignature ->
                            throw SerializationException(
                                "Invalid JWS JSON serialization: object must not contain both " +
                                        "'${SerialNames.SIGNATURE}' and '${SerialNames.SIGNATURES}'"
                            )

                        hasGeneralSignatures ->
                            decoder.json.decodeFromJsonElement(JwsGeneral.Raw.serializer(), jsonElement)

                        hasFlattenedSignature ->
                            decoder.json.decodeFromJsonElement(JwsFlattened.Raw.serializer(), jsonElement)

                        else ->
                            throw SerializationException(
                                "Invalid JWS JSON serialization: object must contain " +
                                        "'${SerialNames.SIGNATURE}' or '${SerialNames.SIGNATURES}'"
                            )
                    }
                }

                else -> throw SerializationException(
                    "Invalid JWS JSON serialization: expected a compact string or JSON object"
                )
            }
        }
    }
}

internal fun JsonObject?.strictUnion(other: JsonObject?): JsonObject {
    if (this == null) return other ?: JsonObject(emptyMap())
    if (other == null) return this

    val duplicates = this.keys intersect other.keys
    require(duplicates.isEmpty()) {
        "Duplicate keys: ${duplicates.joinToString()}"
    }

    return JsonObject(this + other)
}

internal fun ByteArray?.requireAbsentIfEmptyProtectedHeader() {
    // A SerializationException (an IllegalArgumentException), so that decoding fails with the decoding type.
    if (this != null && isEmptyJsonObject())
        throw SerializationException("JWS protected header must be absent when it would otherwise be empty")
}

@PublishedApi
internal fun JsonObject.toProtectedHeaderBytes(): ByteArray =
    joseCompliantSerializer.encodeToString(JsonObject.serializer(), this).encodeToByteArray()

private val EMPTY_JSON_OBJECT_PATTERN = Regex("""\s*\{\s*\}\s*""")

private fun ByteArray.isEmptyJsonObject(): Boolean =
    EMPTY_JSON_OBJECT_PATTERN.matches(decodeUtf8())

/**
 * Decodes received UTF-8 strictly. Replacing invalid sequences with U+FFFD, as plain [decodeToString] does, would let
 * different signed bytes decode to the same header or payload.
 * @throws SerializationException if this is not valid UTF-8
 */
internal fun ByteArray.decodeUtf8(): String = try {
    decodeToString(throwOnInvalidSequence = true)
} catch (e: CharacterCodingException) {
    throw SerializationException("Invalid UTF-8", e)
}
