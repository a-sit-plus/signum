package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.StructuredCoseDecoder
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * Serializes the CWT `aud` claim, which
 * [RFC 8392, Section 3.1.3](https://www.rfc-editor.org/rfc/rfc8392.html#section-3.1.3) allows in two forms, as in a
 * JWT: an array of text strings, or a single text string.
 *
 * Decoding accepts both forms, and a single text string becomes a one-element list. Under
 * [at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer], the type of the item picks the read, and any
 * other item throws a [SerializationException]. Any other decoder (a plain kotlinx `Cbor`) offers no look at the item:
 * there, it tries an array and falls back to a text string. kotlinx checks the major type before it consumes the item,
 * so the fallback starts at the same item.
 *
 * Encoding writes a single audience as a text string and every other list, the empty one included, as an array.
 *
 * Annotate [CwtClaims.audience] in your implementation with `@Serializable(with = CwtAudienceSerializer::class)`: like
 * `@CborLabel`, the annotation is not inherited.
 */
object CwtAudienceSerializer : KSerializer<List<String>> {
    private val audiences = ListSerializer(String.serializer())
    override val descriptor: SerialDescriptor = audiences.descriptor

    override fun serialize(encoder: Encoder, value: List<String>) {
        if (value.size == 1) encoder.encodeString(value.single())
        else encoder.encodeSerializableValue(audiences, value)
    }

    override fun deserialize(decoder: Decoder): List<String> =
        if (decoder is StructuredCoseDecoder) when (decoder.currentView.type) {
            CborRaw.Type.ARRAY -> decoder.decodeSerializableValue(audiences)
            CborRaw.Type.TEXT_STRING -> listOf(decoder.decodeString())
            else -> throw SerializationException(
                "aud must be a text string or an array of text strings, but found ${decoder.currentView.type}"
            )
        } else try {
            decoder.decodeSerializableValue(audiences)
        } catch (_: SerializationException) {
            listOf(decoder.decodeString())
        }
}
