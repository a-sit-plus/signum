package at.asitplus.signum.indispensable.josef.io

import at.asitplus.signum.indispensable.ECCurve
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * Serializes the JWK `crv` parameter as per [RFC 7518](https://datatracker.ietf.org/doc/html/rfc7518#section-6.2.1.1).
 * Only the built-in NIST curves have a JWK name: unknown names decode to `null`, like an absent `crv`, so they are lost
 * and not written back (a known limitation, see "Unknown Values" in the manual). Encoding any other curve throws.
 */
object JwkCurveSerializer : KSerializer<ECCurve?> {

    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("JwkCurveSerializer", PrimitiveKind.STRING)

    private fun crvOf(curve: ECCurve): String? = when {
        curve === ECCurve.SECP_256_R_1 -> "P-256"
        curve === ECCurve.SECP_384_R_1 -> "P-384"
        curve === ECCurve.SECP_521_R_1 -> "P-521"
        else -> null
    }

    private fun curveOf(crv: String): ECCurve? = when (crv) {
        "P-256" -> ECCurve.SECP_256_R_1
        "P-384" -> ECCurve.SECP_384_R_1
        "P-521" -> ECCurve.SECP_521_R_1
        else -> null
    }

    override fun serialize(encoder: Encoder, value: ECCurve?) {
        when (value) {
            null -> encoder.encodeNull()
            else -> encoder.encodeString(
                crvOf(value) ?: throw SerializationException("No JWK curve name for custom curve ${value.name}")
            )
        }
    }

    override fun deserialize(decoder: Decoder): ECCurve? = curveOf(decoder.decodeString())
}
