@file:OptIn(ExperimentalForeignApi::class)
package at.asitplus.signum.supreme.sign

import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.HazardousMaterials
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.internals.*
import at.asitplus.signum.dsl.VerifierConfiguration
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureInput
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.SignatureVerifierProvider
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaPublicKey
import kotlinx.cinterop.ExperimentalForeignApi
import platform.Foundation.NSOSStatusErrorDomain
import platform.Security.SecKeyVerifySignature
import platform.Security.errSecVerifyFailed

/** Built-in [SignatureVerifierProvider] for iOS: ECDSA on built-in curves and RSA, using the Security framework. */
object SupremeCCVerifierProvider : SignatureVerifierProvider {
    override suspend fun verifierFor(algorithm: SignatureAlgorithm, key: PublicKey, config: VerifierConfiguration) = when(algorithm) {
        is EcdsaAlgorithm -> {
            require (key is EcdsaPublicKey)
                { "Attempt to create ECDSA ($algorithm) verifier using non-ECDSA public key ($key)"}
            if (!key.curve.isBuiltIn) null else {
            require(algorithm.matchesRequiredCurve(key.curve)) { "ECDSA requires ${algorithm.requiredCurve}, key uses ${key.curve}" }
            when (algorithm.digest) {
                null -> SupremeCCVerifier.EcdsaPreHashed(algorithm, key)
                else -> SupremeCCVerifier.Ecdsa(algorithm, key)
            }
            }
        }
        is RsaAlgorithm -> {
            require (key is RsaPublicKey)
                { "Attempt to create RSA ($algorithm) verifier using non-RSA public key ($key)" }
            SupremeCCVerifier.Rsa(algorithm, key)
        }
        else -> null
    }
}

/** [SignatureVerifier] using the Security framework; throws [InvalidSignature] if the signature is invalid. */
abstract class SupremeCCVerifier: SignatureVerifier {
    override suspend fun verify(data: SignatureInput, sig: Signature): SignatureVerifier.Success {
        val key = publicKey.toSecKey()
        val (algorithm, format) = signatureAlgorithm.suitableSecKeyAlgAndFormat
        val inputData = data.checkedForDigestlessEcdsa(signatureAlgorithm, publicKey)
            .convertTo(format).collapsed().data.single()
        try {
            /** inner takeIf ensures that only true returns, false will throw. see [corecall] */
            val result = corecall {
                SecKeyVerifySignature(key.value, algorithm,
                    inputData.toNSData().giveToCF(), sig.secKeySignature.toNSData().giveToCF(), error).takeIf { it }
            }
            if (result == true) return SignatureVerifier.Success
            else error("unreachable")
        } catch (x: CoreFoundationException) {
            if ((x.nsError.domain == NSOSStatusErrorDomain) && (x.nsError.code == errSecVerifyFailed.toLong()))
                throw InvalidSignature("Signature failed to verify", x)
            throw x
        }
    }

    class Ecdsa(override val signatureAlgorithm: EcdsaAlgorithm, override val publicKey: EcdsaPublicKey)
        : SupremeCCVerifier(), at.asitplus.signum.indispensable.sign.EcdsaVerifier
    {
        init {
            publicKey.curve.requireBuiltIn()
            require(signatureAlgorithm.matchesRequiredCurve(publicKey.curve)) { "ECDSA requires ${signatureAlgorithm.requiredCurve}, key uses ${publicKey.curve}" }
            require(signatureAlgorithm.digest != null)
        }

        /** Rejects signatures that do not fit the key's curve (e.g. zero-padded scalars), which the Security framework cannot see. */
        override suspend fun verify(data: SignatureInput, sig: Signature): SignatureVerifier.Success {
            requireSignatureFitsCurve(sig)
            return super.verify(data, sig)
        }
    }

    class EcdsaPreHashed(override val signatureAlgorithm: EcdsaAlgorithm, override val publicKey: EcdsaPublicKey)
        : at.asitplus.signum.indispensable.sign.EcdsaVerifier
    {
        init {
            publicKey.curve.requireBuiltIn()
            require(signatureAlgorithm.matchesRequiredCurve(publicKey.curve)) { "ECDSA requires ${signatureAlgorithm.requiredCurve}, key uses ${publicKey.curve}" }
            require(signatureAlgorithm.digest == null)
        }
        private val targetDigest = publicKey.curve.nativeDigest
        private val inner = Ecdsa(EcdsaAlgorithm(targetDigest, null), publicKey)

        override suspend fun verify(data: SignatureInput, sig: Signature): SignatureVerifier.Success {
            @OptIn(HazardousMaterials::class)
            val fakeInput = SignatureInput.unsafeCreate(
                data.checkedForDigestlessEcdsa(signatureAlgorithm, publicKey).asECDSABigInteger(targetDigest.outputLength).toByteArray().ensureSize(targetDigest.outputLength.bytes),
                targetDigest
            )
            return inner.verify(fakeInput, sig)
        }
    }

    class Rsa(override val signatureAlgorithm: RsaAlgorithm, override val publicKey: RsaPublicKey)
        : SupremeCCVerifier(), at.asitplus.signum.indispensable.sign.RsaVerifier {
        /** Rejects signatures that are not exactly as long as the modulus, which the Security framework does not guarantee. */
        override suspend fun verify(data: SignatureInput, sig: Signature): SignatureVerifier.Success {
            requireSignatureFitsModulus(sig)
            return super.verify(data, sig)
        }
    }
}
