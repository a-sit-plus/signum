package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.io.decodeIntOrText
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * A COSE identifier value: an integer or a text string (`int / tstr`), as COSE allows for header labels
 * (`label = int / tstr`, [RFC 9052 Section 1.5](https://www.rfc-editor.org/rfc/rfc9052.html#section-1.5), used by
 * the header buckets of Section 3), for algorithm identifiers (RFC 9052 Section 3.1), and for the values of the key
 * parameters `alg` and `key_ops` ([RFC 9052 Section 7](https://www.rfc-editor.org/rfc/rfc9052.html#section-7)).
 *
 * Two identifiers are equal if they are of the same kind and carry the same value: `Numeric(1)` and `Text("1")` differ.
 */
@Serializable(with = CoseIdentifierSerializer::class)
sealed interface CoseIdentifier {
    /** An integer identifier, such as `-7` for ES256. */
    data class Numeric(val value: Int) : CoseIdentifier {
        override fun toString(): String = value.toString()
    }

    /** A text string identifier. */
    data class Text(val value: String) : CoseIdentifier {
        override fun toString(): String = "\"$value\""
    }
}

/**
 * Serializes a [CoseIdentifier] as a CBOR integer or text string. Decoding rejects every other item, and integers
 * outside the [Int] range, with a [kotlinx.serialization.SerializationException].
 */
object CoseIdentifierSerializer : KSerializer<CoseIdentifier> {
    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("CoseIdentifier", PrimitiveKind.STRING)

    override fun serialize(encoder: Encoder, value: CoseIdentifier) = when (value) {
        is CoseIdentifier.Numeric -> encoder.encodeInt(value.value)
        is CoseIdentifier.Text -> encoder.encodeString(value.value)
    }

    override fun deserialize(decoder: Decoder): CoseIdentifier =
        decoder.decodeIntOrText({ CoseIdentifier.Numeric(it) }, { CoseIdentifier.Text(it) })
}
