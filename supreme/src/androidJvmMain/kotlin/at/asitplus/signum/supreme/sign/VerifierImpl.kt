package at.asitplus.signum.supreme.sign

import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.dsl.JCAProviderRef
import at.asitplus.signum.dsl.VerifierConfiguration
import at.asitplus.signum.dsl.jvm
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureInput
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.SignatureVerifierProvider
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaPublicKey
import java.security.Signature as JCASignature

/**
 * [SignatureVerifier] using the JCA. Fails fast on construction if the JCA cannot verify with the given algorithm and key.
 * Verification throws [InvalidSignature] if the signature is invalid.
 */
abstract class SupremeJVMVerifier(algorithm: SignatureAlgorithm, key: PublicKey, protected val provider: JCAProviderRef) : SignatureVerifier {
    private val jcaPublicKey = key.toJcaPublicKey()
    // fail fast
    init { algorithm.getJCASignatureInstance(provider).apply { initVerify(jcaPublicKey) } }
    private fun verifyWith(jcaSig: JCASignature, data: Sequence<ByteArray>, sig: ByteArray): Boolean {
        data.forEach(jcaSig::update)
        // JCA providers throw SignatureException instead of returning false for some malformed signatures
        // (a DER structure they cannot parse, a value out of range); either way the signature is invalid.
        return try {
            jcaSig.verify(sig)
        } catch (e: java.security.SignatureException) {
            throw InvalidSignature("Signature is cryptographically invalid", e)
        }
    }
    override suspend fun verify(data: SignatureInput, sig: Signature): SignatureVerifier.Success {
        val input = data.checkedForDigestlessEcdsa(signatureAlgorithm, publicKey)
        val success = when {
            (input.format == null) ->
                signatureAlgorithm.getJCASignatureInstance(provider)
                    .apply { initVerify(jcaPublicKey) }
                    .let { verifyWith(it, input.data, sig.jcaSignatureBytes) }
            (input.format == signatureAlgorithm.preHashedSignatureFormat) ->
                signatureAlgorithm.getJCASignatureInstancePreHashed(provider)
                    .apply { initVerify(jcaPublicKey) }
                    .let { verifyWith(it, input.data, sig.jcaSignatureBytes) }
            else ->
                throw IllegalArgumentException("Pre-hashed data (format=${input.format}) is incompatible with $signatureAlgorithm")
        }
        if (success)
            return SignatureVerifier.Success
        else
            throw InvalidSignature("Signature is cryptographically invalid")
    }

    class Ecdsa(override val signatureAlgorithm: EcdsaAlgorithm, override val publicKey: EcdsaPublicKey, provider: JCAProviderRef)
        : SupremeJVMVerifier(signatureAlgorithm, publicKey.also {
            it.curve.requireBuiltIn()
            require(signatureAlgorithm.matchesRequiredCurve(it.curve)) { "ECDSA requires ${signatureAlgorithm.requiredCurve}, key uses ${it.curve}" }
        }, provider), at.asitplus.signum.indispensable.sign.EcdsaVerifier {
        /** Rejects signatures that do not fit the key's curve (e.g. zero-padded scalars), which the JCA cannot see. */
        override suspend fun verify(data: SignatureInput, sig: Signature): SignatureVerifier.Success {
            requireSignatureFitsCurve(sig)
            return super.verify(data, sig)
        }
    }

    class Rsa(override val signatureAlgorithm: RsaAlgorithm, override val publicKey: RsaPublicKey, provider: JCAProviderRef)
        : SupremeJVMVerifier(signatureAlgorithm, publicKey, provider), at.asitplus.signum.indispensable.sign.RsaVerifier {
        /** Rejects signatures that are not exactly as long as the modulus as [InvalidSignature], uniformly across JCA providers. */
        override suspend fun verify(data: SignatureInput, sig: Signature): SignatureVerifier.Success {
            requireSignatureFitsModulus(sig)
            return super.verify(data, sig)
        }
    }
}

/** Built-in [SignatureVerifierProvider] for JVM and Android: ECDSA on built-in curves and RSA, using the JCA. */
object SupremeJVMVerifierProvider : SignatureVerifierProvider {
    override suspend fun verifierFor(algorithm: SignatureAlgorithm, key: PublicKey, config: VerifierConfiguration) =
        when (algorithm) {
            is EcdsaAlgorithm -> {
                require(key is EcdsaPublicKey)
                    { "Cannot instantiate ECDSA ($algorithm) verifier using non-ECDSA public key $key" }
                if (!key.curve.isBuiltIn) null else {
                    require(algorithm.matchesRequiredCurve(key.curve)) { "ECDSA requires ${algorithm.requiredCurve}, key uses ${key.curve}" }
                    SupremeJVMVerifier.Ecdsa(algorithm, key, config.jvm.v.provider)
                }
            }
            is RsaAlgorithm -> {
                require(key is RsaPublicKey)
                    { "Cannot instantiate RSA ($algorithm) verifier using non-RSA public key $key" }
                SupremeJVMVerifier.Rsa(algorithm, key, config.jvm.v.provider)
            }
            else -> null
        }
}
