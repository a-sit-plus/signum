package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.io.decodeIntOrText
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * COSE key type (`kty`), see the [COSE Key Types registry](https://www.iana.org/assignments/cose/cose.xhtml#key-type)
 * and RFC 9053 Section 7. Key types with the same [value] are equal. A [CoseKey] keeps an integer `kty` that is none of
 * the known ones as an [UNKNOWN] key type with its [value].
 */
@Serializable(with = CoseKeyTypeSerializer::class)
open class CoseKeyType private constructor(
    /** The name of this key type, as in [toString]: the name of its constant (such as `EC2`), or `UNKNOWN`. */
    val name: String,
    /** The COSE `kty` value. */
    val value: Int,
) {
    final override fun equals(other: Any?) = (other is CoseKeyType) && (value == other.value)
    final override fun hashCode() = value
    override fun toString(): String = name

    /**
     * A key type that is none of the known ones, with the integer `kty` [value] it was received with.
     *
     * Match it with `==` or by its [value], not with `is UNKNOWN`: a later release may add a constant for the type,
     * which equals the [UNKNOWN] with the same [value].
     */
    class UNKNOWN(value: Int) : CoseKeyType("UNKNOWN", value) {
        override fun toString() = "Unknown COSE key type (kty=$value)"
    }

    companion object {
        /**
         * Octet key pairs (RFC 9053 Section 7.2): keys on curves such as Ed25519 and Ed448, whose public key is
         * [CoseKeyParams.OkpParams.x]. _Indispensable Cosef_ knows the wire format only; registered
         * [CosePublicKeyFormatProvider]s convert the key.
         */
        val OKP = CoseKeyType("OKP", 1)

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

        /** The known key type with `kty` [value], or `null`. */
        internal fun decodeOrNull(value: Int): CoseKeyType? = when (value) {
            OKP.value -> OKP
            EC2.value -> EC2
            RSA.value -> RSA
            SYMMETRIC.value -> SYMMETRIC
            AKP.value -> AKP
            else -> null
        }
    }
}

/**
 * Serializes a [CoseKeyType] as its integer `kty` value. Decoding throws a [SerializationException] for a value other
 * than [CoseKeyType.OKP], [CoseKeyType.EC2], [CoseKeyType.RSA], [CoseKeyType.SYMMETRIC] and [CoseKeyType.AKP], and
 * for a text string. A [CoseKey] decodes its own `kty` and keeps such an integer as a [CoseKeyType.UNKNOWN] instead.
 * An [UNKNOWN][CoseKeyType.UNKNOWN] key type encodes to its value.
 */
object CoseKeyTypeSerializer : KSerializer<CoseKeyType> {

    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("CoseKeyTypeSerializer", PrimitiveKind.INT)

    override fun serialize(encoder: Encoder, value: CoseKeyType) {
        value.let { encoder.encodeInt(it.value) }
    }

    override fun deserialize(decoder: Decoder): CoseKeyType = decoder.decodeIntOrText(
        { decoded ->
            CoseKeyType.decodeOrNull(decoded) ?: throw SerializationException("Unknown COSE key type $decoded")
        },
        { throw SerializationException("Unknown COSE key type \"$it\"") },
    )
}