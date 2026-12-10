package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.ECCurve
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * A JSON Web Key curve, the `crv` parameter of an EC key
 * ([RFC 7518 Section 6.2.1.1](https://www.rfc-editor.org/rfc/rfc7518#section-6.2.1.1)). The known curves are compared
 * by identity. A `crv` that is not one of them decodes to an [UNKNOWN] curve that keeps its [text].
 *
 * This is the wire value, not the curve itself: [toEcCurve] maps it to the [ECCurve] it names. The curves of OKP keys
 * ([RFC 8037 Section 2](https://www.rfc-editor.org/rfc/rfc8037#section-2), such as `Ed25519` and `Ed448`) are no
 * [ECCurve], so they have no constants and decode to [UNKNOWN].
 */
@Serializable(with = JwkCurveSerializer::class)
open class JwkCurve private constructor(
    /** The name of this value's constant, or `UNKNOWN`. */
    val name: String,
    /** The `crv` value. */
    val text: String,
) {
    /**
     * The curve this value names.
     *
     * @throws UnsupportedCryptoException for an [UNKNOWN] curve
     */
    @Throws(UnsupportedCryptoException::class)
    open fun toEcCurve(): ECCurve = when (this) {
        P256 -> ECCurve.SECP_256_R_1
        P384 -> ECCurve.SECP_384_R_1
        P521 -> ECCurve.SECP_521_R_1
        else -> throw UnsupportedCryptoException("Unsupported JWK curve $text")
    }

    override fun toString() = name

    /**
     * A curve that is none of the known ones, with the `crv` [text] it was received with. Equal to another [UNKNOWN]
     * with the same [text], and to nothing else. [toEcCurve] throws.
     */
    class UNKNOWN(text: String) : JwkCurve("UNKNOWN", text) {
        @Throws(UnsupportedCryptoException::class)
        override fun toEcCurve(): ECCurve = throw UnsupportedCryptoException("Unsupported JWK curve $text")
        override fun equals(other: Any?) = (other is UNKNOWN) && (text == other.text)
        override fun hashCode() = text.hashCode()
        override fun toString() = "Unknown JWK curve (crv=$text)"
    }

    companion object {
        /** NIST P-256 ([RFC 7518 Section 6.2.1.1](https://www.rfc-editor.org/rfc/rfc7518#section-6.2.1.1)). */
        val P256 = JwkCurve("P256", "P-256")
        /** NIST P-384 ([RFC 7518 Section 6.2.1.1](https://www.rfc-editor.org/rfc/rfc7518#section-6.2.1.1)). */
        val P384 = JwkCurve("P384", "P-384")
        /** NIST P-521 ([RFC 7518 Section 6.2.1.1](https://www.rfc-editor.org/rfc/rfc7518#section-6.2.1.1)). */
        val P521 = JwkCurve("P521", "P-521")

        /** The known curve with `crv` [text], or an [UNKNOWN] curve that keeps it. */
        internal fun of(text: String): JwkCurve = when (text) {
            P256.text -> P256
            P384.text -> P384
            P521.text -> P521
            else -> UNKNOWN(text)
        }

        /** The JWK curve of a built-in [curve], or `null` for any other curve. */
        internal fun ofBuiltIn(curve: ECCurve): JwkCurve? = when {
            curve === ECCurve.SECP_256_R_1 -> P256
            curve === ECCurve.SECP_384_R_1 -> P384
            curve === ECCurve.SECP_521_R_1 -> P521
            else -> null
        }
    }
}

/**
 * Serializes a [JwkCurve] as its `crv` text. A `crv` that is none of the known curves decodes to a
 * [JwkCurve.UNKNOWN], which encodes back to the same text.
 */
object JwkCurveSerializer : KSerializer<JwkCurve> {

    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("JwkCurveSerializer", PrimitiveKind.STRING)

    override fun serialize(encoder: Encoder, value: JwkCurve) = encoder.encodeString(value.text)

    override fun deserialize(decoder: Decoder): JwkCurve = JwkCurve.of(decoder.decodeString())
}
