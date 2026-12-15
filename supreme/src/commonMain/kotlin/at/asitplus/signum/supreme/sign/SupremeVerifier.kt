package at.asitplus.signum.supreme.sign

import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.dsl.DSLConfigureFn
import at.asitplus.signum.dsl.JCAProviderRef
import at.asitplus.signum.dsl.VerifierConfiguration
import at.asitplus.signum.dsl.jvm
import at.asitplus.signum.ecmath.straussShamir
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.isBuiltIn
import at.asitplus.signum.indispensable.sign.EcdsaVerifier
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureInput
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.SignatureVerifierProvider
import at.asitplus.signum.indispensable.sign.verifierFor

/**
 * ECDSA verifier implemented in Kotlin on top of the digest providers (no platform signature API involved).
 * Obtain instances through [SupremeKotlinVerifierProvider], or just use [verifierFor].
 */
class KotlinEcdsaVerifier
    internal constructor (override val signatureAlgorithm: EcdsaAlgorithm, override val publicKey: EcdsaPublicKey)
    : EcdsaVerifier {
    /**
     * Verifies [sig] over [data].
     *
     * @throws InvalidSignature if the signature is invalid, including if it does not fit the key's curve
     * @throws IllegalArgumentException if [sig] is not an ECDSA signature
     */
    override suspend fun verify(data: SignatureInput, sig: Signature): SignatureVerifier.Success {
        require(sig is EcdsaSignature)
            { "Attempted to validate ${sig::class.simpleName} signature using EC public key" }
        requireSignatureFitsCurve(sig)

        val curve = publicKey.curve

        if (!((sig.r > 0) && (sig.r < curve.order))) {
            throw InvalidSignature("r is not in [1,n-1] (r=${sig.r}, n=${curve.order})")
        }
        if (!((sig.s > 0) && (sig.s < curve.order))) {
            throw InvalidSignature("s is not in [1,n-1] (s=${sig.s}, n=${curve.order})")
        }

        val z = data.checkedForDigestlessEcdsa(signatureAlgorithm, publicKey)
            .convertTo(signatureAlgorithm.digest).asECDSABigInteger(curve.scalarLength)
        val sInv = sig.s.modInverse(curve.order)
        val u1 = (z * sInv).mod(curve.order)
        val u2 = (sig.r * sInv).mod(curve.order)
        val point = straussShamir(u1, curve.generator, u2, publicKey.publicPoint).run {
            tryNormalize() ?: throw InvalidSignature("(x1,y1) = additive zero") }
        if (point.x.residue.mod(curve.order) == sig.r.mod(curve.order)) {
            return SignatureVerifier.Success
        } else {
            throw InvalidSignature("Signature is invalid: x1 != r")
        }
    }
}

/**
 * Provides [KotlinEcdsaVerifier]s for ECDSA over built-in curves.
 * Declines (returns `null`) for every other algorithm and for custom curves.
 * Throws [UnsupportedOperationException] if a specific JCA provider was requested through the verifier configuration.
 */
object SupremeKotlinVerifierProvider : SignatureVerifierProvider {
    override suspend fun verifierFor(algorithm: SignatureAlgorithm, key: PublicKey, config: VerifierConfiguration): SignatureVerifier? {
        if (config.jvm.v.provider != JCAProviderRef.None) throw UnsupportedOperationException("Not substituting Kotlin verifier when specific JCA provider is requested")
        if (algorithm !is EcdsaAlgorithm) return null
        if (key !is EcdsaPublicKey)
            throw IllegalArgumentException("Non-EC public key passed to ECDSA algorithm")
        if (!key.curve.isBuiltIn) return null
        require(algorithm.matchesRequiredCurve(key.curve)) { "ECDSA requires ${algorithm.requiredCurve}, key uses ${key.curve}" }
        return KotlinEcdsaVerifier(algorithm, key)
    }
}

@Deprecated(
    "platform distinction is unsupported in provider system; if you want a particular instantiation, ask that provider specifically",
    ReplaceWith("verifierFor(publicKey, configure)", "at.asitplus.signum.indispensable.sign.verifierFor")
)
suspend fun SignatureAlgorithm.platformVerifierFor
            (publicKey: PublicKey, configure: DSLConfigureFn<VerifierConfiguration> = null) =
    this.verifierFor(publicKey, configure)
