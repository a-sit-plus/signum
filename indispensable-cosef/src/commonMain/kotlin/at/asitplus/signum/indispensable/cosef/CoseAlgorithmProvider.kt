package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm

// @Service
/**
 * Provider contract for COSE signature algorithms which are not built into Signum.
 * Register implementations with `ServiceLoader.register<CoseAlgorithmProvider>(…)`.
 *
 * Signum consults providers only for what it does not cover itself, so a built-in algorithm cannot be replaced.
 * Signing additionally requires that the signer's signatures implement [Signature.coseBytes] (which defaults to
 * [Signature.joseBytes]), and verification uses the usual [at.asitplus.signum.indispensable.sign.SignatureVerifierProvider].
 * Keys are mapped to and from COSE keys separately, by a [CoseKeyFormatProvider].
 */
interface CoseAlgorithmProvider {
    /** The algorithms this provider contributes to [CoseAlgorithm.entries]; `alg` values are resolved against these. */
    val coseAlgorithms: Iterable<CoseAlgorithm.Signature.Custom>

    /**
     * The COSE algorithm denoting [algorithm], or `null` if this provider does not know any.
     * By default, this is the entry of [coseAlgorithms] wrapping an equal [SignatureAlgorithm].
     */
    fun toCoseAlgorithm(algorithm: SignatureAlgorithm): CoseAlgorithm.Signature? =
        coseAlgorithms.firstOrNull { it.algorithm == algorithm }

    /**
     * Parses the signature [signatureBytes] of a `COSE_Sign1` object using [algorithm]
     * ([RFC 9052 Section 4.2](https://www.rfc-editor.org/rfc/rfc9052.html#section-4.2)).
     * Returns `null` if this provider does not know [algorithm], and throws if the bytes are malformed.
     * [Signature.coseBytes] of the result must equal [signatureBytes].
     */
    fun parseCoseSignature(algorithm: CoseAlgorithm.Signature.Custom, signatureBytes: ByteArray): Signature?
}
