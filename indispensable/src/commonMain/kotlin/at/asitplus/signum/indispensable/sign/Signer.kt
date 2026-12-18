package at.asitplus.signum.indispensable.sign

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.dsl.*
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificationRequest
import at.asitplus.signum.indispensable.pki.TbsCertificate
import at.asitplus.signum.indispensable.pki.TbsCertificationRequest

// @Service
/**
 * Generates in-memory keys and creates signers for existing private keys.
 * A null result or a non-fatal failure lets the next provider try. Clean up any side effects before declining
 * and keep key material out of exception messages, causes and `toString()`.
 * Every other exception propagates unchanged.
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
         * Creates a signer for a fresh key pair that lives in memory only, from the newest registered
         * [InMemoryKeysProvider] that accepts [configure]. With _Supreme_ installed, a block that selects no algorithm
         * creates an ECDSA signer on P-384 with SHA-384.
         *
         * @throws at.asitplus.signum.UnsupportedCryptoException if no provider supports the configuration
         */
        suspend fun Ephemeral(configure: DSLConfigureFn<EphemeralSignerConfiguration> = null) =
            ServiceLoader.load<InMemoryKeysProvider>()
                .get(DSL.resolve(::EphemeralSignerConfiguration, configure))
                    { makeEphemeralSigner(it) }
    }
}

/** Signs [data]. */
suspend inline fun Signer.sign(data: ByteArray) =
    sign(SignatureInput(data))
/** Signs the concatenation of [data]. */
suspend inline fun Signer.sign(data: Sequence<ByteArray>) =
    sign(SignatureInput(data))

/**
 * Whether this signer can produce signatures for [algorithm]:
 * * the signer's [Signer.signatureAlgorithm] [equalsCryptographically] equals [algorithm],
 * * for ECDSA, the key is an [EcdsaPublicKey] on a curve that both [algorithm] and the signer's algorithm admit
 *   ([EcdsaAlgorithm.matchesRequiredCurve]),
 * * for RSA, the key is an [RsaPublicKey] of at least [RsaAlgorithm.minimumKeySize].
 *
 * Format-agnostic: JOSE and COSE use it to select a signer for a header algorithm.
 */
fun Signer.isCompatibleWith(algorithm: SignatureAlgorithm): Boolean {
    if (!algorithm.equalsCryptographically(signatureAlgorithm)) return false
    return when (algorithm) {
        is EcdsaAlgorithm -> {
            val curve = (publicKey as? EcdsaPublicKey)?.curve ?: return false
            algorithm.matchesRequiredCurve(curve) &&
                    (signatureAlgorithm as? EcdsaAlgorithm)?.matchesRequiredCurve(curve) == true
        }

        is RsaAlgorithm -> (publicKey as? RsaPublicKey)?.let {
            it.bits.number >= algorithm.minimumKeySize.toUInt() * 8u
        } == true

        else -> true
    }
}

/**
 * Shorthand helper to create an [Certificate] by signing [tbsCertificate].
 * @throws IllegalArgumentException if this signer's algorithm or curve does not match [tbsCertificate]'s algorithm
 */
suspend fun Signer.sign(tbsCertificate: TbsCertificate): Certificate {
    val tbsAlgorithm = tbsCertificate.signatureAlgorithm
    require(signatureAlgorithm.equalsCryptographically(tbsAlgorithm)) {
        "The signer's signature algorithm does not match the TbsCertificate's."
    }
    val signingKey = publicKey
    require(!(tbsAlgorithm is EcdsaAlgorithm && signingKey is EcdsaPublicKey && !tbsAlgorithm.matchesRequiredCurve(signingKey.curve))) {
        "The TbsCertificate's signature algorithm requires ${(tbsAlgorithm as EcdsaAlgorithm).requiredCurve}, the signer uses ${(signingKey as EcdsaPublicKey).curve}."
    }
    return Certificate(
        tbsCertificate = tbsCertificate,
        signatureValue = sign(tbsCertificate.asn1.toDer()).signature
    )
}

/**
 * Shorthand helper to create a [CertificationRequest] by signing [tbsCsr].
 * @throws IllegalArgumentException if this signer's public key does not match [tbsCsr]'s
 */
suspend fun Signer.sign(tbsCsr: TbsCertificationRequest): CertificationRequest {
    require(tbsCsr.publicKey.equalsCryptographically(this.publicKey)) { "The signer's public key does not match the TbsCSR's." }
    return CertificationRequest(
        tbsCsr = tbsCsr, signatureAlgorithm = signatureAlgorithm,
        signatureValue = sign(tbsCsr.asn1.toDer()).signature)
}

/**
 * Creates a signer for the specified [privateKey]. Fails if the key type does not match the signature algorithm type (EC/RSA)
 *
 * A provider's signer must use [privateKey]'s public key and be [compatible][isCompatibleWith] with this algorithm;
 * otherwise it counts as a failure of that provider, and the next one is tried.
 */
suspend fun SignatureAlgorithm.signerFor(
    privateKey: PrivateKey.WithPublicKey,
    configure: DSLConfigureFn<InMemorySignerConfiguration> = null)
: Signer.WithExportableKey {
    val config = DSL.resolve(::InMemorySignerConfiguration, configure)
    return ServiceLoader.load<InMemoryKeysProvider>().get(privateKey)
        { createSignerForKey(this@signerFor, it, config)?.requireBoundTo(this@signerFor, it.publicKey) }
}

/**
 * Returns this signer if it uses [publicKey] and is [compatible][isCompatibleWith] with [algorithm], and throws
 * [IllegalStateException] otherwise. Applied to every signer a provider returns, so that a provider that answers for
 * the wrong key or algorithm fails instead of signing.
 */
internal fun <S : Signer> S.requireBoundTo(algorithm: SignatureAlgorithm, publicKey: PublicKey): S {
    check(this.publicKey.equalsCryptographically(publicKey)) { "The provider returned a signer for a different key" }
    check(isCompatibleWith(algorithm)) { "The provider returned a signer for $signatureAlgorithm, not $algorithm" }
    return this
}

/**
 * Get a verifier for signatures generated by this [Signer].
 * @see SignatureAlgorithm.verifierFor
 */
suspend fun Signer.makeVerifier(configure: DSLConfigureFn<VerifierConfiguration> = null) =
    signatureAlgorithm.verifierFor(publicKey, configure)
