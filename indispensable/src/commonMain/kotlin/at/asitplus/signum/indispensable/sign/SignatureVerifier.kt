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
        replaceWith = ReplaceWith("EcdsaVerifier"))
    typealias ECDSA = EcdsaVerifier

    @Deprecated(message = "Concrete algorithm typess migrated out of SignatureVerifier as part of providerization",
        replaceWith = ReplaceWith("RsaVerifier"))
    typealias RSA = RsaVerifier

    /** Make it explicit that we only return on successful validation */
    data object Success

    /** Verify the signature. Returns [Success] on success. Throws [InvalidSignature] if the signature does not verify. */
    @IgnorableReturnValue
    suspend fun verify(data: SignatureInput, sig: Signature): Success
}
@IgnorableReturnValue
suspend fun SignatureVerifier.verify(data: ByteArray, sig: Signature) =
    verify(SignatureInput(data), sig)
@IgnorableReturnValue
suspend fun SignatureVerifier.verify(data: Sequence<ByteArray>, sig: Signature) =
    verify(SignatureInput(data), sig)
@IgnorableReturnValue
suspend fun SignatureVerifier.verify(data: SignatureInput, sig: AbstractSignature) =
    verify(data, sig.withSignatureAlgorithm(signatureAlgorithm))
@IgnorableReturnValue
suspend fun SignatureVerifier.verify(data: ByteArray, sig: AbstractSignature) =
    verify(SignatureInput(data), sig)
@IgnorableReturnValue
suspend fun SignatureVerifier.verify(data: Sequence<ByteArray>, sig: AbstractSignature) =
    verify(SignatureInput(data), sig)

@IgnorableReturnValue
suspend fun SignatureVerifier.verify(input: TbsCertificate, signature: Signature) =
    verify(input.asn1.toDer(), signature)

@IgnorableReturnValue
suspend fun SignatureVerifier.verify(input: Certificate): SignatureVerifier.Success {
    require(this.signatureAlgorithm.equalsCryptographically(input.signatureAlgorithm)) {
        "The verifier's signature algorithm ${this.signatureAlgorithm} does not match ${input.signatureAlgorithm}"
    }
    return verify(input.tbsCertificate.asn1.toDer(), input.signature)
}

fun CertificationRequest.verifier() =
    this.signatureAlgorithm.verifierFor(this.tbsCsr.publicKey)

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
interface SignatureVerifierProvider {
    /**
     * If this [algorithm] is supported by this provider, return a verifier for the given [key].
     * - If the [SignatureAlgorithm] is unsupported or unrecognized, providers should return null.
     * - If the [SignatureAlgorithm] is supported, but the provided [PublicKey] does not match it, providers should throw.
     */
    fun verifierFor(algorithm: SignatureAlgorithm, key: PublicKey, config: VerifierConfiguration): SignatureVerifier?
}

fun SignatureAlgorithm.verifierFor(key: PublicKey, configure: DSLConfigureFn<VerifierConfiguration> = null): SignatureVerifier {
    val config = DSL.resolve(::VerifierConfiguration, configure)
    return ServiceLoader.load<SignatureVerifierProvider>().get(this) { verifierFor(it, key, config) }
}

fun SpecializedSignatureAlgorithm.verifierFor(key: PublicKey) = this.algorithm.verifierFor(key)

fun TbsCertificate.verifier(configure: DSLConfigureFn<VerifierConfiguration> = null) =
    this.signatureAlgorithm.verifierFor(this.publicKey, configure)

fun Certificate.verifier(configure: DSLConfigureFn<VerifierConfiguration> = null) =
    tbsCertificate.verifier(configure)
