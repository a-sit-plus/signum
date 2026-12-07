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
        /**
         * Currently known algorithms: the families that are not provider-based first ([JwsAlgorithm.MAC.entries],
         * [JweAlgorithm.entries]), then [JwsAlgorithm.Signature.entries]. Computed on each access.
         */
        override val entries: Set<JsonWebAlgorithm>
            get() = LinkedHashSet<JsonWebAlgorithm>(JwsAlgorithm.MAC.entries).apply {
                addAll(JweAlgorithm.entries)
                addAll(JwsAlgorithm.Signature.entries)
            }
    }

    /**
     * An algorithm identifier that is neither a known [JwsAlgorithm] nor a known [JweAlgorithm]. Equal to another
     * [UNKNOWN] with the same identifier.
     */
    @Serializable(with = JwaSerializer::class)
    class UNKNOWN(override val identifier: String) : JsonWebAlgorithm {
        override fun equals(other: Any?) = (other is UNKNOWN) && (identifier == other.identifier)
        override fun hashCode() = identifier.hashCode()
        override fun toString() = "Unknown JWA (identifier='$identifier')"
    }
}

/**
 * Serializes a [JsonWebAlgorithm] as its [JsonWebAlgorithm.identifier]. Decoding searches [JsonWebAlgorithm.entries]
 * (MAC and JWE algorithms before signature algorithms); unrecognized identifiers are decoded as [JsonWebAlgorithm.UNKNOWN].
 */
object JwaSerializer : KSerializer<JsonWebAlgorithm> {
    override val descriptor: SerialDescriptor = PrimitiveSerialDescriptor("JwaSerializer", PrimitiveKind.STRING)

    override fun deserialize(decoder: Decoder): JsonWebAlgorithm {
        val decoded = decoder.decodeString()
        return JsonWebAlgorithm.entries.firstOrNull { it.identifier == decoded }
            ?: JsonWebAlgorithm.UNKNOWN(decoded)
    }

    override fun serialize(encoder: Encoder, value: JsonWebAlgorithm) {
        encoder.encodeString(value.identifier)
    }
}
