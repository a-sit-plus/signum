package at.asitplus.signum.indispensable.josef.mldsa

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.installIndispensableMlDsa
import at.asitplus.signum.indispensable.josef.JwkPublicKeyFormatProvider
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsSignatureAlgorithmProvider
import at.asitplus.signum.indispensable.josef.JwsSignatureValue
import at.asitplus.signum.indispensable.josef.installJosef
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm

/**
 * The JWS signature algorithms for ML-DSA of
 * [RFC 9964 Section 5](https://www.rfc-editor.org/rfc/rfc9964#section-5): `"ML-DSA-65"` ([ML_DSA_65]) and
 * `"ML-DSA-87"` ([ML_DSA_87]), registered in the IANA "JSON Web Signature and Encryption Algorithms" registry
 * ([RFC 9964 Section 8](https://www.rfc-editor.org/rfc/rfc9964#section-8)).
 *
 * The JWS signature value of ML-DSA is the raw FIPS 204 signature encoding, base64url-encoded on the wire
 * ([RFC 9964 Section 5](https://www.rfc-editor.org/rfc/rfc9964#section-5)). A received signature value must have
 * exactly the signature length of the algorithm's parameter set; anything else is rejected.
 *
 * `"ML-DSA-44"` is not supported (see [at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet]): a JWS
 * carrying it is rejected like any other unknown algorithm. ML-DSA public keys convert to and from AKP JWKs through
 * [MlDsaJwkFormat].
 *
 * Registered by [Signum.installJosefMlDsa], which must be called before ML-DSA JWS are signed or decoded.
 */
object MlDsaJwsSignatureAlgorithms : JwsSignatureAlgorithmProvider {

    /** `"ML-DSA-65"`: pure ML-DSA-65 ([RFC 9964 Section 5](https://www.rfc-editor.org/rfc/rfc9964#section-5)). */
    val ML_DSA_65: JwsAlgorithm.Signature = JwsAlgorithm.Signature("ML-DSA-65", MlDsaSignatureAlgorithm.ML_DSA_65)

    /** `"ML-DSA-87"`: pure ML-DSA-87 ([RFC 9964 Section 5](https://www.rfc-editor.org/rfc/rfc9964#section-5)). */
    val ML_DSA_87: JwsAlgorithm.Signature = JwsAlgorithm.Signature("ML-DSA-87", MlDsaSignatureAlgorithm.ML_DSA_87)

    /** Decodes `"ML-DSA-65"` and `"ML-DSA-87"` to [ML_DSA_65] and [ML_DSA_87]; declines any other identifier. */
    override fun decodeFromJws(identifier: String): JwsAlgorithm.Signature? = when (identifier) {
        ML_DSA_65.identifier -> ML_DSA_65
        ML_DSA_87.identifier -> ML_DSA_87
        else -> null
    }

    /** Claims ML-DSA-65 and ML-DSA-87 as [ML_DSA_65] and [ML_DSA_87]; declines any other algorithm. */
    override fun encodeToJws(value: SignatureAlgorithm): JwsAlgorithm.Signature? = when (value) {
        ML_DSA_65.algorithm -> ML_DSA_65
        ML_DSA_87.algorithm -> ML_DSA_87
        else -> null
    }

    /**
     * Parses the raw FIPS 204 signature in [signature] for an [MlDsaSignatureAlgorithm]; returns `null` for any other
     * algorithm.
     *
     * @throws IllegalArgumentException if the signature does not have exactly the signature length of the
     * algorithm's parameter set (FIPS 204 Section 4, Table 2; repeated in
     * [RFC 9964 Section 5](https://www.rfc-editor.org/rfc/rfc9964#section-5))
     */
    override fun parseJwsSignature(signatureAlgorithm: SignatureAlgorithm, signature: JwsSignatureValue): Signature? {
        if (signatureAlgorithm !is MlDsaSignatureAlgorithm) return null
        val bytes = signature.bytes
        val set = signatureAlgorithm.parameterSet
        require(bytes.size.toUInt() == set.signatureLength.bytes) {
            "${set.jcaName} signature must be ${set.signatureLength.bytes} bytes, got ${bytes.size}"
        }
        return MlDsaSignature(bytes)
    }

    /**
     * The raw FIPS 204 signature of an [MlDsaSignature]; `null` for any other signature.
     *
     * @throws IllegalArgumentException if the signature length is not that of a supported parameter set, so that
     * nothing is emitted that [parseJwsSignature] would refuse
     */
    override fun encodeToJws(value: Signature): JwsSignatureValue? =
        (value as? MlDsaSignature)?.let { sig ->
            require(supportedSignatureLengths.contains(sig.rawBytes.size.toUInt())) {
                "ML-DSA signature of ${sig.rawBytes.size} bytes matches no supported parameter set"
            }
            JwsSignatureValue(sig.rawBytes)
        }

    private val supportedSignatureLengths
        get() = listOf(ML_DSA_65, ML_DSA_87).map { (it.algorithm as MlDsaSignatureAlgorithm).parameterSet.signatureLength.bytes }
}

/**
 * `"ML-DSA-65"` ([RFC 9964 Section 5](https://www.rfc-editor.org/rfc/rfc9964#section-5)), i.e.
 * [MlDsaJwsSignatureAlgorithms.ML_DSA_65].
 *
 * Accessing it does not install anything: call [Signum.installJosefMlDsa] before signing or decoding with it.
 */
val JwsAlgorithm.Signature.Companion.ML_DSA_65: JwsAlgorithm.Signature
    get() = MlDsaJwsSignatureAlgorithms.ML_DSA_65

/**
 * `"ML-DSA-87"` ([RFC 9964 Section 5](https://www.rfc-editor.org/rfc/rfc9964#section-5)), i.e.
 * [MlDsaJwsSignatureAlgorithms.ML_DSA_87].
 *
 * Accessing it does not install anything: call [Signum.installJosefMlDsa] before signing or decoding with it.
 */
val JwsAlgorithm.Signature.Companion.ML_DSA_87: JwsAlgorithm.Signature
    get() = MlDsaJwsSignatureAlgorithms.ML_DSA_87

private val initializeJosefMlDsa by lazy {
    Signum.installJosef()
    Signum.installIndispensableMlDsa()
    ServiceLoader.register<JwsSignatureAlgorithmProvider>(MlDsaJwsSignatureAlgorithms)
    ServiceLoader.register<JwkPublicKeyFormatProvider>(MlDsaJwkFormat)
}

/**
 * Installs ML-DSA for JOSE ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)): calls [Signum.installJosef] and
 * [Signum.installIndispensableMlDsa], then registers [MlDsaJwsSignatureAlgorithms] and the AKP key format
 * [MlDsaJwkFormat]. Lazy and idempotent.
 *
 * Nothing installs this implicitly, also not for applications that only verify: call it before signing or decoding
 * an ML-DSA JWS or JWK. Until then, `"ML-DSA-65"` and `"ML-DSA-87"` are unknown JWS algorithms (and decode as
 * [at.asitplus.signum.indispensable.josef.JsonWebAlgorithm.UNKNOWN] in a `JsonWebKey`'s `alg`).
 */
fun Signum.installJosefMlDsa() {
    initializeJosefMlDsa
}
