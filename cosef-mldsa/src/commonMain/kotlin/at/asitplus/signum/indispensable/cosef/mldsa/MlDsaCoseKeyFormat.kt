package at.asitplus.signum.indispensable.cosef.mldsa

import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseKey
import at.asitplus.signum.indispensable.cosef.CoseKeyParams
import at.asitplus.signum.indispensable.cosef.CoseKeyType
import at.asitplus.signum.indispensable.cosef.CosePublicKeyFormatProvider
import at.asitplus.signum.indispensable.cosef.toCoseAlgorithm
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm

/**
 * ML-DSA public keys as AKP COSE keys ([RFC 9964 Section 3](https://www.rfc-editor.org/rfc/rfc9964#section-3)):
 * `kty` `7` (AKP), `alg` `-49` (ML-DSA-65) or `-50` (ML-DSA-87), and `pub` (label `-1`), the raw FIPS 204 public key
 * encoding.
 *
 * Claims AKP keys whose `alg` is an ML-DSA COSE algorithm and declines everything else, including AKP keys of other
 * algorithms. `ML-DSA-44` (`-48`) is not supported, so its keys decode with a [CoseAlgorithm.UNKNOWN] `alg`, like
 * those of any unknown algorithm, and do not convert to a public key. A private key (`priv`, label `-2`) decodes as
 * its public key: [CoseKey] drops `priv`.
 *
 * Registered by [Signum.installCosefMlDsa], which must be called before an ML-DSA COSE key is decoded. A key decoded
 * before that keeps a [CoseAlgorithm.UNKNOWN] `alg`, and its [CoseKey.toPublicKey] throws
 * [at.asitplus.signum.UnsupportedCryptoException]; decode it again after installing the bridge.
 */
object MlDsaCoseKeyFormat : CosePublicKeyFormatProvider {
    /** The AKP COSE key of an [MlDsaPublicKey]; `null` for any other key. */
    override fun encodeToCose(value: PublicKey): CoseKey? =
        (value as? MlDsaPublicKey)?.let {
            CoseKey(
                type = CoseKeyType.AKP,
                algorithm = it.signatureAlgorithm.toCoseAlgorithm(),
                keyParams = CoseKeyParams.AkpParams(it.rawBytes),
            )
        }

    /**
     * The [MlDsaPublicKey] of an AKP COSE key with an ML-DSA `alg`; `null` for any other key.
     *
     * @throws IllegalArgumentException if `pub` does not have the public key length of the parameter set
     * (FIPS 204 Section 4, Table 2)
     */
    override fun decodeFromCose(key: CoseKey): PublicKey? {
        if (key.type !== CoseKeyType.AKP) return null
        val algorithm = (key.algorithm as? CoseAlgorithm.Signature)?.algorithm as? MlDsaSignatureAlgorithm ?: return null
        val params = key.keyParams as? CoseKeyParams.AkpParams ?: throw IllegalArgumentException("An AKP key requires pub")
        return MlDsaPublicKey(algorithm.parameterSet, params.pub)
    }
}
