package at.asitplus.signum.indispensable.josef.io

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonEncoder
import kotlinx.serialization.json.JsonPrimitive

/**
 * Serializes the JWT `aud` claim, which
 * [RFC 7519, Section 4.1.3](https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.3) allows in two forms: an
 * array of strings, or a single string when the JWT has one audience.
 *
 * In JSON, decoding accepts both forms, and a single string becomes a one-element list. Anything else (a number, an
 * object, an array holding something other than strings) throws a [SerializationException]. Encoding writes a single
 * audience as a string and every other list, the empty one included, as an array. Other formats read and write a
 * plain list of strings.
 *
 * Annotate [at.asitplus.signum.indispensable.josef.JwtPayload.audience] in your implementation with
 * `@Serializable(with = JwtAudienceSerializer::class)`: like `@SerialName`, the annotation is not inherited.
 */
object JwtAudienceSerializer : KSerializer<List<String>> {

    private val list = ListSerializer(String.serializer())

    @OptIn(ExperimentalSerializationApi::class)
    override val descriptor: SerialDescriptor =
        SerialDescriptor("at.asitplus.signum.indispensable.josef.io.JwtAudienceSerializer", list.descriptor)

    override fun deserialize(decoder: Decoder): List<String> {
        if (decoder !is JsonDecoder) return list.deserialize(decoder)
        return when (val element = decoder.decodeJsonElement()) {
            is JsonArray -> element.map { it.audience() }
            else -> listOf(element.audience())
        }
    }

    override fun serialize(encoder: Encoder, value: List<String>) {
        if (encoder is JsonEncoder && value.size == 1) encoder.encodeString(value.single())
        else list.serialize(encoder, value)
    }

    private fun JsonElement.audience(): String =
        (this as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: throw SerializationException("aud must be a string or an array of strings, found: $this")
}
