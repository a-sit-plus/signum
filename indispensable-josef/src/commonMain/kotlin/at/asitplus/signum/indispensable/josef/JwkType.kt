@file:OptIn(SignumInternals::class)

package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.Enumeration
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.providerEntries
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * A JSON Web Key type, the `kty` parameter, with [text] as its wire value.
 *
 * Signum supports [EC], [RSA] and [SYM] itself. Third parties add key types by contributing them through a
 * [JwkFormatProvider]. Instances are equal if their [text]s are equal.
 *
 * See [RFC 7517 Section 4.1](https://www.rfc-editor.org/rfc/rfc7517.html#section-4.1)
 */
@Serializable(with = JwkTypeSerializer::class)
class JwkType(val text: String) {
    override fun equals(other: Any?) = this === other || (other is JwkType && text == other.text)
    override fun hashCode() = text.hashCode()
    override fun toString() = text

    companion object : Enumeration<JwkType> {
        /** Elliptic curve keys */
        val EC = JwkType("EC")
        /** RSA keys */
        val RSA = JwkType("RSA")
        /** Symmetric keys, `oct` */
        val SYM = JwkType("oct")

        /** Currently known key types: built-ins plus those contributed by registered [JwkFormatProvider]s. */
        override val entries: Set<JwkType>
            get() = setOf(EC, RSA, SYM) + providerEntries<JwkFormatProvider, JwkType> { keyTypes }
    }
}

/** Serializes a [JwkType] as its [JwkType.text]; key types not in [JwkType.entries] are decoded as `null`. */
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