package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.Enumeration
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * Supported JSON Web Key types.
 *
 * See [RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517#section-4)
 */
@Serializable(with = JwkTypeSerializer::class)
class JwkType private constructor(
    /** The name of this value's constant (formerly the enum constant name). */
    val name: String,
    /** The `kty` value. */
    val text: String,
) {
    override fun toString() = name

    companion object : Enumeration<JwkType> {
        /** Elliptic curve keys ([RFC 7518 Section 6.2](https://www.rfc-editor.org/rfc/rfc7518#section-6.2)). */
        val EC = JwkType("EC", "EC")
        /** RSA keys ([RFC 7518 Section 6.3](https://www.rfc-editor.org/rfc/rfc7518#section-6.3)). */
        val RSA = JwkType("RSA", "RSA")
        /** Symmetric keys ([RFC 7518 Section 6.4](https://www.rfc-editor.org/rfc/rfc7518#section-6.4)). */
        val SYM = JwkType("SYM", "oct")
        /**
         * Algorithm key pairs ([RFC 9964 Section 3](https://www.rfc-editor.org/rfc/rfc9964#section-3)): the key is
         * [JsonWebKey.pub], in the format its [JsonWebKey.algorithm] defines, which is required.
         */
        val AKP = JwkType("AKP", "AKP")

        /** The built-in key types. A static set. */
        override val entries: Set<JwkType> by lazy { linkedSetOf(EC, RSA, SYM, AKP) }

        /** The values in [entries], formerly the enum's values. */
        @Deprecated("JwkType is no longer an enum", ReplaceWith("entries.toTypedArray()"))
        fun values(): Array<JwkType> = entries.toTypedArray()

        /** The value whose [name] is [name], formerly the enum's `valueOf`. */
        @Deprecated("JwkType is no longer an enum", ReplaceWith("entries.firstOrNull { it.name == name } ?: throw IllegalArgumentException(\"No JwkType named \" + name)"))
        @Throws(IllegalArgumentException::class)
        fun valueOf(name: String): JwkType =
            entries.firstOrNull { it.name == name } ?: throw IllegalArgumentException("No JwkType named $name")
    }
}

/**
 * Serializes a [JwkType] as its `kty` text. An unknown `kty` decodes to `null`, like an absent one, so it is lost and
 * not written back (a known limitation, see "Unknown Values" in the manual).
 */
object JwkTypeSerializer : KSerializer<JwkType?> {

    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("JwkTypeSerializer", PrimitiveKind.STRING)

    override fun serialize(encoder: Encoder, value: JwkType?) {
        value?.let { encoder.encodeString(it.text) }
    }

    override fun deserialize(decoder: Decoder): JwkType? {
        val decoded = decoder.decodeString()
        return JwkType.entries.firstOrNull { it.text == decoded }
    }
}