package at.asitplus.signum.indispensable.sign

import at.asitplus.awesn1.Asn1StructuralException
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.dsl.*
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificationRequest
import at.asitplus.signum.indispensable.pki.TbsCertificate
import at.asitplus.signum.indispensable.pki.TbsCertificationRequest

// @Service
/**
 * Provider contract for in-memory keys: ephemeral key generation and signers for existing private keys.
 *
 * A provider declines (returns `null` or throws [at.asitplus.signum.UnsupportedCryptoException]) **before** it
 * generates a key or transfers key material anywhere. After that, the registry cannot tell a decline from a failure:
 * a provider must not decline late, but fail with [at.asitplus.signum.ProviderOperationFailed] (or let its backend
 * exception escape), so that no other provider generates a second key or receives the same private key. The same holds
 * for an [at.asitplus.signum.UnsupportedCryptoException] escaping a nested lookup after such a side effect: catch it
 * narrowly and throw [at.asitplus.signum.ProviderOperationFailed].
 *
 * If [InMemorySignerConfiguration.keyAgreement] is set, the signer must be an
 * [at.asitplus.signum.indispensable.agree.UsableECDHPrivateValue]; decline up front if you cannot provide one.
 */
interface InMemoryKeysProvider {
    /** Create a new [Signer.WithExportableKey] given [config].
     * Implementers may choose to re-use some of Signum's scaffolding:
     * - On JVM, see Signum's `SupremeEphemeralJvmSigner`, which forwards to `JcaMappingProvider`.
     * - On iOS, see Signum's `SupremeIosEphemeralSigner`.
     */
    suspend fun makeEphemeralSigner(config: EphemeralSignerConfiguration): Signer.WithExportableKey?

    /** Create a [Signer.WithExportableKey] using the given [algorithm]/[privateKey] combination.
     * Implementers may choose to re-use some of Signum's scaffolding:
     * - On JVM, see Signum's `SupremeEphemeralJvmSigner`, which forwards to `JcaMappingProvider`.
     * - On iOS, see Signum's `SupremeIosEphemeralSigner`.
     */
    suspend fun createSignerForKey(algorithm: SignatureAlgorithm, privateKey: PrivateKey.WithPublicKey, config: InMemorySignerConfiguration): Signer.WithExportableKey?
}

/**
 * Shared interface of all objects that can sign data.
 * Signatures are created using the [signatureAlgorithm], and can be verified using [publicKey], potentially with a [verifierFor] this object.
 *
 * Signers for your platform can be accessed using `PlatformSigningProvider`, provided by Supreme.
 *
 * Ephemeral signers can be obtained using
 * ```
 * Signer.Ephemeral {
 *   /* optional key configuration */
 * }
 * ```
 * This will generate a temporary key and return a Signer for it.
 *
 * Instantiations may also be [WithAlias], usually because they come from a signing provider.
 * They may also be [Attestable].
 *
 * Some signers [mayRequireUserUnlock]. If needed, they will ask for user interaction when you try to [sign] data.
 * You can try to authenticate a signer ahead of time using [trySetupUninterruptedSigning]; but it might do nothing for some Signers.
 * There is never a guarantee that signing is uninterrupted if [mayRequireUserUnlock] is true.
 *
 */
interface Signer {
    val signatureAlgorithm: SignatureAlgorithm
    val publicKey: PublicKey

    /** Whether the signer may ask for user interaction when [sign] is called */
    val mayRequireUserUnlock: Boolean get() = true

    @Deprecated(message = "Concrete algorithm types migrated out of Signer as part of providerization",
        replaceWith = ReplaceWith("ECDSASigner", "at.asitplus.signum.indispensable.sign.ECDSASigner"))
    typealias ECDSA = ECDSASigner

    @Deprecated(message = "Concrete algorithm types migrated out of Signer as part of providerization",
        replaceWith = ReplaceWith("RSASigner", "at.asitplus.signum.indispensable.sign.RSASigner"))
    typealias RSA = RSASigner

    interface WithExportableKey : Signer {
        @SecretExposure
        suspend fun exportPrivateKey(): PrivateKey.WithPublicKey

    }

    /** Some [Signer]s are retrieved from a signing provider, such as a key store, and have a string [alias]. */
    interface WithAlias : Signer {
        val alias: String
    }

    /** Some [Signer]s might have an attestation of some sort */
    interface Attestable<AttestationT : Attestation> : Signer {
        val attestation: AttestationT?
    }

    /** Try to ensure that the Signer is ready to immediately sign data, on a best-effort basis.
     * For example, if user authorization allows signing for a given timeframe, this will prompts for authorization now.
     *
     * If ahead-of-time authorization makes no sense for this [Signer], does nothing. */
    suspend fun trySetupUninterruptedSigning() {}

    /** Signs data. Might ask for user confirmation first if this [Signer] [mayRequireUserUnlock]. */
    suspend fun sign(data: SignatureInput): SignatureResult<*>

    companion object {
        /**
         * Generates an ephemeral key as configured by [configure], using the loaded [InMemoryKeysProvider]s.
         * @throws at.asitplus.signum.UnsupportedCryptoException if no provider supports the configuration
         * @throws at.asitplus.signum.ProviderOperationFailed if the selected provider fails, or returns a signer
         *   without key agreement support although [InMemorySignerConfiguration.keyAgreement] was requested
         */
        suspend fun Ephemeral(configure: DSLConfigureFn<EphemeralSignerConfiguration> = null): WithExportableKey {
            val config = DSL.resolve(::EphemeralSignerConfiguration, configure)
            return ServiceLoader.load<InMemoryKeysProvider>()
                .getSuspending(config) { makeEphemeralSigner(it)?.requireCapabilities(it, this) }
        }
    }
}

/** Signs [data]. */
suspend inline fun Signer.sign(data: ByteArray) =
    sign(SignatureInput(data))
/** Signs the concatenation of [data]. */
suspend inline fun Signer.sign(data: Sequence<ByteArray>) =
    sign(SignatureInput(data))

/** Shorthand helper to create an [Certificate] by signing [tbsCertificate] */
suspend fun Signer.sign(tbsCertificate: TbsCertificate): Certificate {
    val tbsAlgorithm = tbsCertificate.signatureAlgorithm
    if (!signatureAlgorithm.equalsCryptographically(tbsAlgorithm))
        throw Asn1StructuralException("The signer's signature algorithm does not match the TbsCertificate's.")
    val signingKey = publicKey
    if (tbsAlgorithm is EcdsaAlgorithm && signingKey is EcdsaPublicKey && !tbsAlgorithm.matchesRequiredCurve(signingKey.curve))
        throw Asn1StructuralException("The TbsCertificate's signature algorithm requires ${tbsAlgorithm.requiredCurve}, the signer uses ${signingKey.curve}.")
    return Certificate(
        tbsCertificate = tbsCertificate,
        signatureValue = sign(tbsCertificate.asn1.toDer()).signature
    )
}

/** Shorthand helper to create a [CertificationRequest] by signing [tbsCsr] */
suspend fun Signer.sign(tbsCsr: TbsCertificationRequest): CertificationRequest {
    if (!tbsCsr.publicKey.equalsCryptographically(this.publicKey))
        throw Asn1StructuralException("The signer's public key does not match the TbsCSR's.")
    return CertificationRequest(
        tbsCsr = tbsCsr, signatureAlgorithm = signatureAlgorithm,
        signatureValue = sign(tbsCsr.asn1.toDer()).signature)
}

/**
 * Creates a signer for the specified [privateKey] from the loaded [InMemoryKeysProvider]s.
 * @throws IllegalArgumentException if the key does not fit this algorithm (EC/RSA, or the curve an ECDSA algorithm
 *   requires); checked before any provider is asked
 * @throws at.asitplus.signum.UnsupportedCryptoException if no provider supports the key
 * @throws at.asitplus.signum.ProviderOperationFailed if the selected provider fails, or returns a signer without key
 *   agreement support although [InMemorySignerConfiguration.keyAgreement] was requested
 */
suspend fun SignatureAlgorithm.signerFor(
    privateKey: PrivateKey.WithPublicKey,
    configure: DSLConfigureFn<InMemorySignerConfiguration> = null)
: Signer.WithExportableKey {
    requireKeyFits(privateKey.publicKey)
    val config = DSL.resolve(::InMemorySignerConfiguration, configure)
    return ServiceLoader.load<InMemoryKeysProvider>().getSuspending(privateKey)
        { createSignerForKey(this@signerFor, it, config)?.requireCapabilities(config, this) }
}

/** A signer returned for a request that asked for key agreement must support it; anything else is terminal. */
internal fun Signer.WithExportableKey.requireCapabilities(config: InMemorySignerConfiguration, provider: Any) = also {
    if (config.keyAgreement && it !is at.asitplus.signum.indispensable.agree.UsableECDHPrivateValue)
        throw at.asitplus.signum.ProviderOperationFailed(
            "In-memory key creation", ServiceLoader.providerLabel(provider), "signer without key agreement support")
}

/**
 * Argument validation Signum performs before provider selection: the key must fit the algorithm family (EC/RSA) and,
 * for ECDSA, the curve the algorithm requires. Other algorithms are left to their providers.
 */
internal fun SignatureAlgorithm.requireKeyFits(key: PublicKey) {
    when (this) {
        is EcdsaAlgorithm -> {
            require(key is EcdsaPublicKey) { "ECDSA requires an EC key, got ${key::class.simpleName}" }
            require(matchesRequiredCurve(key.curve)) { "$this requires ${requiredCurve?.name}, the key uses ${key.curve.name}" }
        }
        is RsaAlgorithm -> require(key is RsaPublicKey) { "RSA requires an RSA key, got ${key::class.simpleName}" }
        else -> {}
    }
}

/**
 * Get a verifier for signatures generated by this [Signer].
 * @see SignatureAlgorithm.verifierFor
 */
suspend fun Signer.makeVerifier(configure: DSLConfigureFn<VerifierConfiguration> = null) =
    signatureAlgorithm.verifierFor(publicKey, configure)
