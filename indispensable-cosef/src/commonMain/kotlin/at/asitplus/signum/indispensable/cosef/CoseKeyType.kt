@file:OptIn(SignumInternals::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.Enumeration
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.providerEntries
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import at.asitplus.signum.indispensable.cosef.io.decodeIntExact
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * A COSE key type, the `kty` parameter, with [value] as its wire value.
 *
 * Signum supports [EC2], [RSA] and [SYMMETRIC] itself. Third parties add key types by contributing them through a
 * [CoseKeyFormatProvider]; their keys carry [CoseKeyParams.AkpParams]. Instances are equal if their [value]s are equal.
 *
 * See [RFC 9052 Section 7.1](https://www.rfc-editor.org/rfc/rfc9052.html#section-7.1)
 */
@Serializable(with = CoseKeyTypeSerializer::class)
class CoseKeyType(val value: Int) {
    override fun equals(other: Any?) = this === other || (other is CoseKeyType && value == other.value)
    override fun hashCode() = value
    override fun toString() = value.toString()

    companion object : Enumeration<CoseKeyType> {
        /** Elliptic curve keys with x- and y-coordinates */
        val EC2 = CoseKeyType(2)
        /** RSA keys */
        val RSA = CoseKeyType(3)
        /** Symmetric keys */
        val SYMMETRIC = CoseKeyType(4)

        /** Currently known key types: built-ins plus those contributed by registered [CoseKeyFormatProvider]s. */
        override val entries: Set<CoseKeyType>
            get() = setOf(EC2, RSA, SYMMETRIC) + providerEntries<CoseKeyFormatProvider, CoseKeyType> { keyTypes }
    }
}

object CoseKeyTypeSerializer : KSerializer<CoseKeyType> {

    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("CoseKeyTypeSerializer", PrimitiveKind.INT)

    override fun serialize(encoder: Encoder, value: CoseKeyType) {
        value.let { encoder.encodeInt(it.value) }
    }

    override fun deserialize(decoder: Decoder): CoseKeyType {
        val decoded = decoder.decodeIntExact()
        return CoseKeyType.entries.firstOrNull { it.value == decoded }
            ?: throw IllegalArgumentException("Not known: $decoded")
    }
}