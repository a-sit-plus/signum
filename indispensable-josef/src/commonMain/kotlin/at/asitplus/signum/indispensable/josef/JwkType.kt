package at.asitplus.signum.indispensable.josef

import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * A JSON Web Key type, the `kty` parameter ([RFC 7517 Section 4.1](https://www.rfc-editor.org/rfc/rfc7517#section-4.1)).
 * Types with the same [text] are equal. A `kty` that is none of the known ones decodes to an [UNKNOWN] type that keeps
 * its [text].
 */
@Serializable(with = JwkTypeSerializer::class)
open class JwkType private constructor(
    /** The name of this value's constant (formerly the enum constant name), or `UNKNOWN`. */
    val name: String,
    /** The `kty` value. */
    val text: String,
) {
    final override fun equals(other: Any?) = (other is JwkType) && (text == other.text)
    final override fun hashCode() = text.hashCode()
    override fun toString() = name

    /**
     * A key type that is none of the known ones, with the `kty` [text] it was received with.
     *
     * Match it with `==` or by its [text], not with `is UNKNOWN`: a later release may add a constant for the type,
     * which equals the [UNKNOWN] with the same [text].
     */
    class UNKNOWN(text: String) : JwkType("UNKNOWN", text) {
        override fun toString() = "Unknown JWK type (kty=$text)"
    }

    companion object {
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
        /**
         * Octet key pairs ([RFC 8037 Section 2](https://www.rfc-editor.org/rfc/rfc8037#section-2)): keys on curves
         * such as Ed25519 and Ed448, whose public key is [JsonWebKey.x]. _Indispensable Josef_ knows the wire format
         * only; registered [JwkPublicKeyFormatProvider]s convert the key.
         */
        val OKP = JwkType("OKP", "OKP")

        /** The known type with `kty` [text], or an [UNKNOWN] type that keeps it. */
        internal fun of(text: String): JwkType = when (text) {
            EC.text -> EC
            RSA.text -> RSA
            SYM.text -> SYM
            AKP.text -> AKP
            OKP.text -> OKP
            else -> UNKNOWN(text)
        }
    }
}

/**
 * Serializes a [JwkType] as its `kty` text. A `kty` that is none of the known types decodes to a [JwkType.UNKNOWN],
 * which encodes back to the same text.
 */
object JwkTypeSerializer : KSerializer<JwkType?> {

    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("JwkTypeSerializer", PrimitiveKind.STRING)

    override fun serialize(encoder: Encoder, value: JwkType?) {
        value?.let { encoder.encodeString(it.text) }
    }

    override fun deserialize(decoder: Decoder): JwkType = JwkType.of(decoder.decodeString())
}
