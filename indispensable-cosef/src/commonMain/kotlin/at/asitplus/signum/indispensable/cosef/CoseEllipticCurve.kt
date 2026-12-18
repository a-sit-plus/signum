package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.cosef.io.decodeIntOrText
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * COSE elliptic curve (`crv`), see the [COSE Elliptic Curves registry](https://www.iana.org/assignments/cose/cose.xhtml#elliptic-curves)
 * and RFC 9053 Section 7.1. Curves with the same [value] are equal. An integer `crv` that is none of the known ones
 * decodes to an [UNKNOWN] curve that keeps its [value].
 *
 * The known curves are the EC2 curves that map to an [ECCurve]. The curves of OKP keys (such as Ed25519 and Ed448,
 * [CoseKeyParams.OkpParams]) are no [ECCurve], so they have no constants and decode to [UNKNOWN].
 */
@Serializable(with = CoseEllipticCurveSerializer::class)
open class CoseEllipticCurve private constructor(
    /** The name of this curve, as in [toString]: the name of its constant (such as `P256`), or `UNKNOWN`. */
    val name: String,
    /** The COSE `crv` value. */
    val value: Int,
) {
    final override fun equals(other: Any?) = (other is CoseEllipticCurve) && (value == other.value)
    final override fun hashCode() = value
    override fun toString(): String = name

    /**
     * The curve this value names.
     *
     * @throws UnsupportedCryptoException for an [UNKNOWN] curve
     */
    @Throws(UnsupportedCryptoException::class)
    fun toEcCurve(): ECCurve = when (this) {
        P256 -> ECCurve.SECP_256_R_1
        P384 -> ECCurve.SECP_384_R_1
        P521 -> ECCurve.SECP_521_R_1
        else -> throw UnsupportedCryptoException("Unsupported COSE curve $value")
    }
    //X25519(4),
    //X448(5),
    //Ed25519(6),
    //Ed448(7);

    /**
     * A curve that is none of the known ones, with the integer `crv` [value] it was received with. [toEcCurve] throws.
     *
     * Match it with `==` or by its [value], not with `is UNKNOWN`: a later release may add a constant for the curve,
     * which equals the [UNKNOWN] with the same [value].
     */
    class UNKNOWN(value: Int) : CoseEllipticCurve("UNKNOWN", value) {
        override fun toString() = "Unknown COSE curve (crv=$value)"
    }

    companion object {
        /** NIST P-256 */
        val P256 = CoseEllipticCurve("P256", 1)

        /** NIST P-384 */
        val P384 = CoseEllipticCurve("P384", 2)

        /** NIST P-521 */
        val P521 = CoseEllipticCurve("P521", 3)

        /** The known curve with `crv` [value], or an [UNKNOWN] curve that keeps it. */
        internal fun of(value: Int): CoseEllipticCurve = when (value) {
            P256.value -> P256
            P384.value -> P384
            P521.value -> P521
            else -> UNKNOWN(value)
        }

        /** The COSE curve of a built-in [curve], or `null` for any other curve. */
        internal fun ofBuiltIn(curve: ECCurve): CoseEllipticCurve? = when {
            curve === ECCurve.SECP_256_R_1 -> P256
            curve === ECCurve.SECP_384_R_1 -> P384
            curve === ECCurve.SECP_521_R_1 -> P521
            else -> null
        }
    }
}

/**
 * Serializes a [CoseEllipticCurve] as its integer `crv` value. An integer that is none of the known curves decodes to a
 * [CoseEllipticCurve.UNKNOWN], which encodes back to the same value. A text string (`crv` is `int / tstr`,
 * RFC 9053 Section 7.1) decodes to `null`, as [CoseKey] does.
 */
object CoseEllipticCurveSerializer : KSerializer<CoseEllipticCurve?> {

    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("CoseEllipticCurveSerializer", PrimitiveKind.INT)

    override fun serialize(encoder: Encoder, value: CoseEllipticCurve?) {
        value?.let { encoder.encodeInt(it.value) }
    }

    override fun deserialize(decoder: Decoder): CoseEllipticCurve? = decoder.decodeIntOrText(
        { decoded -> CoseEllipticCurve.of(decoded) },
        { null },
    )
}
