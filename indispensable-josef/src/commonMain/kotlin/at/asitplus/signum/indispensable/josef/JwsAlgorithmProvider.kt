package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm

// @Service
/**
 * Provider contract for JWS signature algorithms which are not built into Signum.
 * Register implementations with `ServiceLoader.register<JwsAlgorithmProvider>(…)`.
 *
 * Signum consults providers only for what it does not cover itself, so a built-in algorithm cannot be replaced.
 * Signing additionally requires that the signer's signatures implement [Signature.joseBytes], and verification uses the
 * usual [at.asitplus.signum.indispensable.sign.SignatureVerifierProvider].
 * Keys are mapped to and from JWK separately, by a [JwkFormatProvider].
 */
interface JwsAlgorithmProvider {
    /** The algorithms this provider contributes to [JwsAlgorithm.entries]; `alg` values are resolved against these. */
    val jwsAlgorithms: Iterable<JwsAlgorithm.Signature.Custom>

    /**
     * The JWS algorithm denoting [algorithm], or `null` if this provider does not know any.
     * By default, this is the entry of [jwsAlgorithms] wrapping an equal [SignatureAlgorithm].
     */
    fun toJwsAlgorithm(algorithm: SignatureAlgorithm): JwsAlgorithm.Signature? =
        jwsAlgorithms.firstOrNull { it.algorithm == algorithm }

    /**
     * Parses the (not base64url-encoded) JWS Signature [signatureBytes] of [algorithm].
     * Returns `null` if this provider does not know [algorithm], and throws if the bytes are malformed.
     * [Signature.joseBytes] of the result must equal [signatureBytes].
     */
    fun parseJwsSignature(algorithm: JwsAlgorithm.Signature.Custom, signatureBytes: ByteArray): Signature?
}
