package at.asitplus.signum.indispensable.sign

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.dsl.DSL
import at.asitplus.signum.dsl.DSLConfigureFn
import at.asitplus.signum.dsl.VerifierConfiguration
import at.asitplus.signum.indispensable.AbstractSignature
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificationRequest
import at.asitplus.signum.indispensable.pki.TbsCertificate

interface SignatureVerifier {
    val signatureAlgorithm: SignatureAlgorithm
    val publicKey: PublicKey

    @Deprecated(message = "Concrete algorithm typess migrated out of SignatureVerifier as part of providerization",
        replaceWith = ReplaceWith("EcdsaVerifier", "at.asitplus.signum.indispensable.sign.EcdsaVerifier"))
    typealias ECDSA = EcdsaVerifier

    @Deprecated(message = "Concrete algorithm typess migrated out of SignatureVerifier as part of providerization",
        replaceWith = ReplaceWith("RsaVerifier", "at.asitplus.signum.indispensable.sign.RsaVerifier"))
    typealias RSA = RsaVerifier

    /** Make it explicit that we only return on successful validation */
    data object Success

    /** Verify the signature. Returns [Success] on success. Throws [InvalidSignature] if the signature does not verify. */
    @IgnorableReturnValue
    suspend fun verify(data: SignatureInput, sig: Signature): Success
}
/** Verifies [sig] over [data]. Throws [InvalidSignature] if it does not verify. */
@IgnorableReturnValue
suspend fun SignatureVerifier.verify(data: ByteArray, sig: Signature) =
    verify(SignatureInput(data), sig)
/** Verifies [sig] over the concatenation of [data]. Throws [InvalidSignature] if it does not verify. */
@IgnorableReturnValue
suspend fun SignatureVerifier.verify(data: Sequence<ByteArray>, sig: Signature) =
    verify(SignatureInput(data), sig)
/** Verifies [sig], which is completed with this verifier's signature algorithm. Throws [InvalidSignature] if it does not verify. */
@IgnorableReturnValue
suspend fun SignatureVerifier.verify(data: SignatureInput, sig: AbstractSignature) =
    verify(data, sig.withSignatureAlgorithm(signatureAlgorithm))
/** Verifies [sig] over [data], completing it with this verifier's signature algorithm. Throws [InvalidSignature] if it does not verify. */
@IgnorableReturnValue
suspend fun SignatureVerifier.verify(data: ByteArray, sig: AbstractSignature) =
    verify(SignatureInput(data), sig)
/** Verifies [sig] over the concatenation of [data], completing it with this verifier's signature algorithm. Throws [InvalidSignature] if it does not verify. */
@IgnorableReturnValue
suspend fun SignatureVerifier.verify(data: Sequence<ByteArray>, sig: AbstractSignature) =
    verify(SignatureInput(data), sig)

/** Verifies [signature] over the DER encoding of [input]. Throws [InvalidSignature] if it does not verify. */
@IgnorableReturnValue
suspend fun SignatureVerifier.verify(input: TbsCertificate, signature: Signature) =
    verify(input.asn1.toDer(), signature)

/** Verifies the signature of [input] over its TBS certificate. Throws [IllegalArgumentException] if this verifier's signature algorithm does not match the certificate's, and [InvalidSignature] if the signature does not verify. */
@IgnorableReturnValue
suspend fun SignatureVerifier.verify(input: Certificate): SignatureVerifier.Success {
    require(this.signatureAlgorithm.equalsCryptographically(input.signatureAlgorithm)) {
        "The verifier's signature algorithm ${this.signatureAlgorithm} does not match ${input.signatureAlgorithm}"
    }
    return verify(input.tbsCertificate.asn1.toDer(), input.signature)
}

/** Creates a verifier for this request, using the request's own public key. */
suspend fun CertificationRequest.verifier() =
    this.signatureAlgorithm.verifierFor(this.tbsCsr.publicKey)

/** Verifies the proof of possession of this request, using its own public key. Throws [InvalidSignature] if it does not verify. */
suspend fun CertificationRequest.verify() =
    this.verifier().verify(this)

@IgnorableReturnValue
/** Verify the proof of possession of the contained public key. Asserts that [this] matches the encoded [CertificationRequest.publicKey].
 * @see SignatureVerifier.verify */
suspend fun SignatureVerifier.verify(input: CertificationRequest): SignatureVerifier.Success {
    require(this.signatureAlgorithm.equalsCryptographically(input.signatureAlgorithm)) {
        "The verifier's signature algorithm ${this.signatureAlgorithm} does not match ${input.signatureAlgorithm}"
    }
    require(this.publicKey == input.publicKey)
    return verify(input.tbsCsr.asn1.toDer(), input.signature)
}

// @Service
/** Provider contract for creating [SignatureVerifier]s. */
interface SignatureVerifierProvider {
    /**
     * If this [algorithm] is supported by this provider, return a verifier for the given [key].
     * - If the [SignatureAlgorithm], the [key] or the [config] is unsupported or unrecognized, return `null` (or throw
     *   [at.asitplus.signum.UnsupportedCryptoException]), so that the next provider is asked.
     * - For ECDSA and RSA, [verifierFor] has already checked that the [key] fits the [algorithm]. For other algorithms,
     *   a provider that recognizes the algorithm but gets a key that cannot fit it may throw
     *   [IllegalArgumentException]; like any other exception, this ends the lookup with
     *   [at.asitplus.signum.ProviderOperationFailed].
     */
    suspend fun verifierFor(algorithm: SignatureAlgorithm, key: PublicKey, config: VerifierConfiguration): SignatureVerifier?
}

/**
 * Creates a [SignatureVerifier] for [key] from the loaded [SignatureVerifierProvider]s. [configure] adjusts the
 * [VerifierConfiguration].
 * @throws IllegalArgumentException if the key does not fit this algorithm (EC/RSA, or the curve an ECDSA algorithm
 *   requires); checked before any provider is asked
 * @throws at.asitplus.signum.UnsupportedCryptoException if no provider supports the algorithm and key
 * @throws at.asitplus.signum.ProviderOperationFailed if the selected provider fails
 */
suspend fun SignatureAlgorithm.verifierFor(key: PublicKey, configure: DSLConfigureFn<VerifierConfiguration> = null): SignatureVerifier {
    requireKeyFits(key)
    val config = DSL.resolve(::VerifierConfiguration, configure)
    return ServiceLoader.load<SignatureVerifierProvider>().getSuspending(this) { verifierFor(it, key, config) }
}

/** Creates a [SignatureVerifier] for [key] using `algorithm`. */
suspend fun SpecializedSignatureAlgorithm.verifierFor(key: PublicKey) = this.algorithm.verifierFor(key)

/** Creates a verifier for the signature algorithm and public key of this TBS certificate, i.e. for self-signed certificates. [configure] adjusts the [VerifierConfiguration]. */
suspend fun TbsCertificate.verifier(configure: DSLConfigureFn<VerifierConfiguration> = null) =
    this.signatureAlgorithm.verifierFor(this.publicKey, configure)

/** Creates a verifier for the signature algorithm and public key of this certificate, i.e. for self-signed certificates. [configure] adjusts the [VerifierConfiguration]. */
suspend fun Certificate.verifier(configure: DSLConfigureFn<VerifierConfiguration> = null) =
    tbsCertificate.verifier(configure)
