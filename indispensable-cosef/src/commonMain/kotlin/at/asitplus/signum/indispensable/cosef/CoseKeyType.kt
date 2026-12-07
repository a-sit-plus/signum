package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.Enumeration

import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import at.asitplus.signum.indispensable.cosef.io.decodeIntOrText
import kotlinx.serialization.SerializationException
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * COSE key type (`kty`), see the [COSE Key Types registry](https://www.iana.org/assignments/cose/cose.xhtml#key-type)
 * and RFC 9053 Section 7. Values are compared by identity; [entries] lists all of them.
 */
@Serializable(with = CoseKeyTypeSerializer::class)
class CoseKeyType private constructor(
    /** The name of this key type, as in [toString]: the name of its constant (such as `EC2`). */
    val name: String,
    /** The COSE `kty` value. */
    val value: Int,
) {
    override fun toString(): String = name

    companion object : Enumeration<CoseKeyType> {
        /** Elliptic curve keys with x and y coordinate (RFC 9053 Section 7.1.1). */
        val EC2 = CoseKeyType("EC2", 2)

        /** RSA keys (RFC 8230 Section 4). */
        val RSA = CoseKeyType("RSA", 3)

        /** Symmetric keys (RFC 9053 Section 7.3). */
        val SYMMETRIC = CoseKeyType("SYMMETRIC", 4)

        /**
         * Algorithm key pairs (RFC 9964 Section 3): the key is [CoseKeyParams.AkpParams.pub], in the format the key's
         * [CoseKey.algorithm] defines, which is required.
         */
        val AKP = CoseKeyType("AKP", 7)

        override val entries: Set<CoseKeyType> by lazy { linkedSetOf(EC2, RSA, SYMMETRIC, AKP) }

        @Deprecated("CoseKeyType is no longer an enum", ReplaceWith("entries.toTypedArray()"))
        fun values(): Array<CoseKeyType> = entries.toTypedArray()

        @Deprecated(
            "CoseKeyType is no longer an enum",
            ReplaceWith(
                "entries.firstOrNull { it.name == name } ?: throw IllegalArgumentException(\"No CoseKeyType named \$name\")"
            )
        )
        fun valueOf(name: String): CoseKeyType =
            entries.firstOrNull { it.name == name } ?: throw IllegalArgumentException("No CoseKeyType named $name")
    }
}

/**
 * Serializes a [CoseKeyType] as its integer `kty` value. Decoding throws a [SerializationException] for a value that
 * is not in [CoseKeyType.entries], and for a text string. A [CoseKey] decodes its own `kty` and turns such a value into
 * a `null` [CoseKey.type] instead.
 */
object CoseKeyTypeSerializer : KSerializer<CoseKeyType> {

    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("CoseKeyTypeSerializer", PrimitiveKind.INT)

    override fun serialize(encoder: Encoder, value: CoseKeyType) {
        value.let { encoder.encodeInt(it.value) }
    }

    override fun deserialize(decoder: Decoder): CoseKeyType = decoder.decodeIntOrText(
        { decoded -> CoseKeyType.entries.firstOrNull { it.value == decoded } ?: throw SerializationException("Unknown COSE key type $decoded") },
        { throw SerializationException("Unknown COSE key type \"$it\"") },
    )
}