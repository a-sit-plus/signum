package at.asitplus.signum.indispensable.sign

import at.asitplus.signum.rethrowingAs
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.equalsCryptographically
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

    @Deprecated(message = "Concrete algorithm types migrated out of SignatureVerifier as part of providerization",
        replaceWith = ReplaceWith("EcdsaVerifier", "at.asitplus.signum.indispensable.sign.EcdsaVerifier"))
    typealias ECDSA = EcdsaVerifier

    @Deprecated(message = "Concrete algorithm types migrated out of SignatureVerifier as part of providerization",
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

/**
 * Verifies the signature of [input] over its TBS certificate. Throws [IllegalArgumentException] if this verifier's
 * signature algorithm does not match the certificate's, and [InvalidSignature] if the signature does not verify,
 * including a signature value that cannot be parsed.
 */
@IgnorableReturnValue
suspend fun SignatureVerifier.verify(input: Certificate): SignatureVerifier.Success {
    require(this.signatureAlgorithm.equalsCryptographically(input.signatureAlgorithm)) {
        "The verifier's signature algorithm ${this.signatureAlgorithm} does not match ${input.signatureAlgorithm}"
    }
    return verify(input.tbsCertificate.asn1.toDer(), parsedSignature("certificate") { input.signature })
}

/**
 * Parses a signature value for verification: a malformed value is an [InvalidSignature], an unsupported algorithm
 * stays an [at.asitplus.signum.UnsupportedCryptoException].
 */
@OptIn(SignumInternals::class)
private inline fun parsedSignature(of: String, parse: () -> Signature): Signature =
    rethrowingAs<InvalidSignature, Signature>({ InvalidSignature("The $of's signature value cannot be parsed", it) }, parse)

/** Creates a verifier for this request, using the request's own public key. */
suspend fun CertificationRequest.verifier() =
    this.signatureAlgorithm.verifierFor(this.tbsCsr.publicKey)

/** Verifies the proof of possession of this request, using its own public key. Throws [InvalidSignature] if it does not verify. */
@IgnorableReturnValue
suspend fun CertificationRequest.verify() =
    this.verifier().verify(this)

@IgnorableReturnValue
/** Verify the proof of possession of the contained public key. Asserts that [this] matches the encoded [CertificationRequest.publicKey].
 * Throws [InvalidSignature] if the signature does not verify, including a signature value that cannot be parsed.
 * @see SignatureVerifier.verify */
suspend fun SignatureVerifier.verify(input: CertificationRequest): SignatureVerifier.Success {
    require(this.signatureAlgorithm.equalsCryptographically(input.signatureAlgorithm)) {
        "The verifier's signature algorithm ${this.signatureAlgorithm} does not match ${input.signatureAlgorithm}"
    }
    require(this.publicKey == input.publicKey)
    return verify(input.tbsCsr.asn1.toDer(), parsedSignature("certification request") { input.signature })
}

// @Service
/** Provider contract for creating [SignatureVerifier]s. */
interface SignatureVerifierProvider {
    /**
     * If this [algorithm] is supported by this provider, return a verifier for the given [key].
     * A null result or a non-fatal exception lets the next provider try.
     * Other exceptions, including errors for a key that does not match the algorithm, propagate unchanged.
     */
    suspend fun verifierFor(algorithm: SignatureAlgorithm, key: PublicKey, config: VerifierConfiguration): SignatureVerifier?
}

/** Creates a [SignatureVerifier] for [key] from the loaded [SignatureVerifierProvider]s. [configure] adjusts the [VerifierConfiguration]. */
suspend fun SignatureAlgorithm.verifierFor(key: PublicKey, configure: DSLConfigureFn<VerifierConfiguration> = null): SignatureVerifier {
    val config = DSL.resolve(::VerifierConfiguration, configure)
    return ServiceLoader.load<SignatureVerifierProvider>().get(this) { algorithm ->
        // A verifier for another algorithm or key counts as a failure of its provider; the next one is tried.
        verifierFor(algorithm, key, config)?.also { verifier ->
            check(verifier.signatureAlgorithm.equalsCryptographically(algorithm)) {
                "The provider returned a verifier for ${verifier.signatureAlgorithm}, not $algorithm"
            }
            check(verifier.publicKey.equalsCryptographically(key)) { "The provider returned a verifier for a different key" }
        }
    }
}

/** Creates a [SignatureVerifier] for [key] using `algorithm`. */
suspend fun SpecializedSignatureAlgorithm.verifierFor(key: PublicKey) = this.algorithm.verifierFor(key)

/** Creates a verifier for the signature algorithm and public key of this TBS certificate, i.e. for self-signed certificates. [configure] adjusts the [VerifierConfiguration]. */
suspend fun TbsCertificate.verifier(configure: DSLConfigureFn<VerifierConfiguration> = null) =
    this.signatureAlgorithm.verifierFor(this.publicKey, configure)

/** Creates a verifier for the signature algorithm and public key of this certificate, i.e. for self-signed certificates. [configure] adjusts the [VerifierConfiguration]. */
suspend fun Certificate.verifier(configure: DSLConfigureFn<VerifierConfiguration> = null) =
    tbsCertificate.verifier(configure)
