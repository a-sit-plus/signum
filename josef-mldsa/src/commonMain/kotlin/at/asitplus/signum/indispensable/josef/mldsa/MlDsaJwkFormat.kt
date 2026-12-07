package at.asitplus.signum.indispensable.josef.mldsa

import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JwkPublicKeyFormatProvider
import at.asitplus.signum.indispensable.josef.JwkType
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.toJwsAlgorithm
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm

/**
 * ML-DSA public keys as AKP JSON Web Keys ([RFC 9964 Section 3](https://www.rfc-editor.org/rfc/rfc9964#section-3)):
 * `kty` `"AKP"`, `alg` `"ML-DSA-65"` or `"ML-DSA-87"`, and `pub`, the raw FIPS 204 public key encoding.
 *
 * Claims AKP keys whose `alg` is an ML-DSA JWS algorithm and declines everything else, including AKP keys of other
 * algorithms. `"ML-DSA-44"` is not supported, so its keys are rejected like those of any unknown algorithm.
 * Private keys (`priv`) are not supported.
 *
 * Registered by [Signum.installJosefMlDsa], which must be called before an ML-DSA JWK is decoded: until then, its
 * `alg` is unknown.
 */
object MlDsaJwkFormat : JwkPublicKeyFormatProvider {
    /** The AKP JWK of an [MlDsaPublicKey]; `null` for any other key. */
    override fun encodeToJwk(value: PublicKey): JsonWebKey? =
        (value as? MlDsaPublicKey)?.let {
            JsonWebKey(type = JwkType.AKP, algorithm = it.signatureAlgorithm.toJwsAlgorithm(), pub = it.rawBytes)
        }

    /**
     * The [MlDsaPublicKey] of an AKP JWK with an ML-DSA `alg`; `null` for any other key.
     *
     * @throws IllegalArgumentException if `pub` is missing or does not have the public key length of the parameter
     * set (FIPS 204 Section 4, Table 2)
     */
    override fun decodeFromJwk(jwk: JsonWebKey): PublicKey? {
        if (jwk.type !== JwkType.AKP) return null
        val algorithm = (jwk.algorithm as? JwsAlgorithm.Signature)?.algorithm as? MlDsaSignatureAlgorithm ?: return null
        val pub = jwk.pub ?: throw IllegalArgumentException("An AKP key requires pub")
        return MlDsaPublicKey(algorithm.parameterSet, pub)
    }
}
