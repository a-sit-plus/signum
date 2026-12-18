package at.asitplus.signum.indispensable.cosef.mldsa

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CosePublicKeyFormatProvider
import at.asitplus.signum.indispensable.cosef.CoseSignatureAlgorithmProvider
import at.asitplus.signum.indispensable.cosef.CoseSignatureValue
import at.asitplus.signum.indispensable.cosef.installCosef
import at.asitplus.signum.indispensable.installIndispensableMlDsa
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm

/**
 * The COSE signature algorithms for ML-DSA of
 * [RFC 9964 Section 5](https://www.rfc-editor.org/rfc/rfc9964#section-5): `ML-DSA-65` (`-49`, [ML_DSA_65]) and
 * `ML-DSA-87` (`-50`, [ML_DSA_87]), registered in the IANA "COSE Algorithms" registry
 * ([RFC 9964 Section 8](https://www.rfc-editor.org/rfc/rfc9964#section-8)).
 *
 * The COSE signature value of ML-DSA is the raw FIPS 204 signature encoding, carried as is in the `signature` byte
 * string of a `COSE_Sign1` or `COSE_Signature` ([RFC 9964 Section 5](https://www.rfc-editor.org/rfc/rfc9964#section-5),
 * RFC 9052 Section 4). A received signature value must have exactly the signature length of the algorithm's parameter
 * set; anything else is rejected.
 *
 * `ML-DSA-44` (`-48`) is not supported (see [at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet]): a COSE
 * structure carrying it is rejected like any other unknown algorithm. ML-DSA public keys convert to and from AKP COSE
 * keys through [MlDsaCoseKeyFormat].
 *
 * Registered by [Signum.installCosefMlDsa], which must be called before ML-DSA COSE structures are signed or decoded.
 */
object MlDsaCoseSignatureAlgorithms : CoseSignatureAlgorithmProvider {

    /** `ML-DSA-65` (`-49`): pure ML-DSA-65 ([RFC 9964 Section 5](https://www.rfc-editor.org/rfc/rfc9964#section-5)). */
    val ML_DSA_65: CoseAlgorithm.Signature = CoseAlgorithm.Signature(-49, MlDsaSignatureAlgorithm.ML_DSA_65)

    /** `ML-DSA-87` (`-50`): pure ML-DSA-87 ([RFC 9964 Section 5](https://www.rfc-editor.org/rfc/rfc9964#section-5)). */
    val ML_DSA_87: CoseAlgorithm.Signature = CoseAlgorithm.Signature(-50, MlDsaSignatureAlgorithm.ML_DSA_87)

    /** Decodes `-49` to [ML_DSA_65] and `-50` to [ML_DSA_87]; declines any other identifier. */
    override fun decodeFromCose(value: Int): CoseAlgorithm.Signature? = when (value) {
        ML_DSA_65.coseValue -> ML_DSA_65
        ML_DSA_87.coseValue -> ML_DSA_87
        else -> null
    }

    /** Claims ML-DSA-65 and ML-DSA-87 as [ML_DSA_65] and [ML_DSA_87]; declines any other algorithm. */
    override fun encodeToCose(value: SignatureAlgorithm): CoseAlgorithm.Signature? = when (value) {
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
    override fun parseCoseSignature(signatureAlgorithm: SignatureAlgorithm, signature: CoseSignatureValue): Signature? {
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
     * nothing is emitted that [parseCoseSignature] would refuse
     */
    override fun encodeToCose(value: Signature): CoseSignatureValue? =
        (value as? MlDsaSignature)?.let { sig ->
            require(supportedSignatureLengths.contains(sig.rawBytes.size.toUInt())) {
                "ML-DSA signature of ${sig.rawBytes.size} bytes matches no supported parameter set"
            }
            CoseSignatureValue(sig.rawBytes)
        }

    private val supportedSignatureLengths
        get() = listOf(ML_DSA_65, ML_DSA_87).map { (it.algorithm as MlDsaSignatureAlgorithm).parameterSet.signatureLength.bytes }
}

/**
 * `ML-DSA-65` (`-49`, [RFC 9964 Section 5](https://www.rfc-editor.org/rfc/rfc9964#section-5)), i.e.
 * [MlDsaCoseSignatureAlgorithms.ML_DSA_65].
 *
 * Accessing it does not install anything: call [Signum.installCosefMlDsa] before signing or decoding with it.
 */
val CoseAlgorithm.Signature.Companion.ML_DSA_65: CoseAlgorithm.Signature
    get() = MlDsaCoseSignatureAlgorithms.ML_DSA_65

/**
 * `ML-DSA-87` (`-50`, [RFC 9964 Section 5](https://www.rfc-editor.org/rfc/rfc9964#section-5)), i.e.
 * [MlDsaCoseSignatureAlgorithms.ML_DSA_87].
 *
 * Accessing it does not install anything: call [Signum.installCosefMlDsa] before signing or decoding with it.
 */
val CoseAlgorithm.Signature.Companion.ML_DSA_87: CoseAlgorithm.Signature
    get() = MlDsaCoseSignatureAlgorithms.ML_DSA_87

private val initializeCosefMlDsa by lazy {
    Signum.installCosef()
    Signum.installIndispensableMlDsa()
    ServiceLoader.register<CoseSignatureAlgorithmProvider>(MlDsaCoseSignatureAlgorithms)
    ServiceLoader.register<CosePublicKeyFormatProvider>(MlDsaCoseKeyFormat)
}

/**
 * Installs ML-DSA for COSE ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)): calls [Signum.installCosef] and
 * [Signum.installIndispensableMlDsa], then registers [MlDsaCoseSignatureAlgorithms] and the AKP key format
 * [MlDsaCoseKeyFormat]. Lazy and idempotent.
 *
 * Nothing installs this implicitly, also not for applications that only verify: call it before signing or decoding
 * an ML-DSA COSE structure. Until then, `-49` and `-50` are unknown COSE algorithms: as the `alg` of a header, they fail
 * to decode with a `SerializationException`, and a `CoseKey` keeps them as `CoseAlgorithm.UNKNOWN`.
 */
fun Signum.installCosefMlDsa() {
    initializeCosefMlDsa
}
