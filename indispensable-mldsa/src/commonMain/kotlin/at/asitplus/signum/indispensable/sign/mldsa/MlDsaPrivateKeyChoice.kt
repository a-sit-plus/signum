package at.asitplus.signum.indispensable.sign.mldsa

import at.asitplus.awesn1.serialization.Asn1Tag
import at.asitplus.signum.indispensable.SecretExposure
import kotlinx.serialization.Serializable
import kotlin.jvm.JvmInline

/**
 * The wire model of the ML-DSA private key inside a PKCS#8 `privateKey` OCTET STRING (RFC 9881 Section 6):
 *
 * ```
 * ML-DSA-xx-PrivateKey ::= CHOICE {
 *   seed [0] OCTET STRING (SIZE (32)),
 *   expandedKey OCTET STRING,
 *   both SEQUENCE {
 *     seed OCTET STRING (SIZE (32)),
 *     expandedKey OCTET STRING } }
 * ```
 *
 * The ASN.1 module uses implicit tags, so `seed` is a context-specific primitive `[0]`.
 * Sizes are validated when mapping to [MlDsaPrivateKey].
 */
@Serializable
internal sealed interface MlDsaPrivateKeyChoice {

    /** `seed [0] IMPLICIT OCTET STRING (SIZE (32))` */
    @Serializable
    @JvmInline
    @Asn1Tag(tagNumber = 0u, tagClass = Asn1Tag.Class.CONTEXT_SPECIFIC, constructed = Asn1Tag.ConstructedBit.PRIMITIVE)
    value class Seed(val seed: ByteArray) : MlDsaPrivateKeyChoice

    /** `expandedKey OCTET STRING` */
    @Serializable
    @JvmInline
    value class ExpandedKey(val expandedKey: ByteArray) : MlDsaPrivateKeyChoice

    /** `both SEQUENCE { seed OCTET STRING (SIZE (32)), expandedKey OCTET STRING }` */
    @Serializable
    class Both(val seed: ByteArray, val expandedKey: ByteArray) : MlDsaPrivateKeyChoice

    /** Maps to a private key of parameter set [set], validating the sizes. */
    fun toPrivateKey(set: MlDsaParameterSet): MlDsaPrivateKey.WithoutPublicKey = when (this) {
        is Seed -> MlDsaPrivateKey.WithoutPublicKey(set, seed, null)
        is ExpandedKey -> MlDsaPrivateKey.WithoutPublicKey(set, null, expandedKey)
        is Both -> MlDsaPrivateKey.WithoutPublicKey(set, seed, expandedKey)
    }

    companion object {
        /** The form that holds exactly what [key] holds. It contains the private key. */
        @SecretExposure
        fun of(key: MlDsaPrivateKey): MlDsaPrivateKeyChoice {
            val seed = key.seed
            val expandedKey = key.expandedKey
            return when {
                seed != null && expandedKey != null -> Both(seed, expandedKey)
                seed != null -> Seed(seed)
                else -> ExpandedKey(checkNotNull(expandedKey))
            }
        }
    }
}
