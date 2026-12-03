package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.Enumeration
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/** A JOSE algorithm identifier as used in the `alg` and `enc` header parameters. Known JWS and JWE algorithms are listed in [entries]; unrecognized identifiers are represented by [UNKNOWN]. */
@Suppress("SERIALIZER_TYPE_INCOMPATIBLE")
@Serializable(with = JwaSerializer::class)
interface JsonWebAlgorithm {
    val identifier: String

    companion object : Enumeration<JsonWebAlgorithm> {
        // A getter, since JWS algorithms are extensible by providers and registration stays mutable after first access.
        override val entries: Set<JsonWebAlgorithm>
            get() = JwsAlgorithm.entries + JweAlgorithm.entries
    }

    /** An algorithm identifier that is neither a known [JwsAlgorithm] nor a known [JweAlgorithm]. */
    @Serializable(with = JwaSerializer::class)
    class UNKNOWN(override val identifier: String) : JsonWebAlgorithm {
        override fun toString() = "Unknown JWA (identifier='$identifier')"
    }
}

/** Serializes a [JsonWebAlgorithm] as its [JsonWebAlgorithm.identifier]; unrecognized identifiers are decoded as [JsonWebAlgorithm.UNKNOWN]. */
object JwaSerializer : KSerializer<JsonWebAlgorithm> {
    override val descriptor: SerialDescriptor = PrimitiveSerialDescriptor("JwaSerializer", PrimitiveKind.STRING)

    override fun deserialize(decoder: Decoder): JsonWebAlgorithm {
        val decoded = decoder.decodeString()
        return JwsAlgorithm.entries.firstOrNull { it.identifier == decoded }
            ?: JweAlgorithm.entries.firstOrNull { it.identifier == decoded }
            ?: JsonWebAlgorithm.UNKNOWN(decoded)
    }

    override fun serialize(encoder: Encoder, value: JsonWebAlgorithm) {
        encoder.encodeString(value.identifier)
    }
}
