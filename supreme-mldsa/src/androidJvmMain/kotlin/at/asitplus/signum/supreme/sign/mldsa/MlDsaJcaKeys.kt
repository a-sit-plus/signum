package at.asitplus.signum.supreme.sign.mldsa

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.dsl.EphemeralSignerConfiguration
import at.asitplus.signum.dsl.InMemorySignerConfiguration
import at.asitplus.signum.dsl.JCAProviderRef
import at.asitplus.signum.dsl.VerifierConfiguration
import at.asitplus.signum.dsl.jvm
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.JcaMappingProvider
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.sign.InMemoryKeysProvider
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureInput
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.SignatureVerifierProvider
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPrivateKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKeyDerivationProvider
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm
import at.asitplus.signum.supreme.sign.SupremeEphemeralJvmSigner
import at.asitplus.signum.indispensable.sign.InvalidSignature
import java.security.Provider
import java.security.PrivateKey as JcaPrivateKey

/**
 * An in-memory ML-DSA signer backed by a JCA private key, on the JVM and on Android.
 * Created by `Signer.Ephemeral { mlDsa { } }` and by `signerFor` with an [MlDsaPrivateKey.WithPublicKey].
 */
open class MlDsaJvmSigner internal constructor(
    privateKey: JcaPrivateKey,
    provider: JCAProviderRef,
    final override val publicKey: MlDsaPublicKey,
) : SupremeEphemeralJvmSigner(privateKey, provider) {
    private val jcaPrivateKey = privateKey
    final override val signatureAlgorithm: MlDsaSignatureAlgorithm = publicKey.signatureAlgorithm
    final override fun parseFromJca(bytes: ByteArray): Signature = MlDsaSignature(bytes)

    @SecretExposure
    final override suspend fun exportPrivateKey(): MlDsaPrivateKey.WithPublicKey = jcaPrivateKey.toMlDsaPrivateKey(publicKey)
}

/**
 * Verifies ML-DSA signatures through the JCA: platform-first (see [selectMlDsaVerification]), Bouncy Castle otherwise.
 * Fails fast on construction if no provider can verify with [publicKey].
 */
internal class MlDsaJcaVerifier(
    override val signatureAlgorithm: MlDsaSignatureAlgorithm,
    override val publicKey: MlDsaPublicKey,
    provider: JCAProviderRef,
) : SignatureVerifier {
    private val verification = selectMlDsaVerification(publicKey, provider)

    /** The JCA provider that verifies; exposed for tests. */
    internal val jcaProvider: Provider get() = verification.provider

    override suspend fun verify(data: SignatureInput, sig: Signature): SignatureVerifier.Success {
        val signature = signatureAlgorithm.requireValidSignature(sig)
        require(data.format == null) { "Pre-hashed data (format=${data.format}) is incompatible with $signatureAlgorithm" }
        val valid = verification.newSignature().run {
            initVerify(verification.key)
            data.data.forEach(::update)
            // The JDK's ML-DSA throws instead of returning false for a malformed hint encoding (FIPS 204 Algorithm 21)
            try { verify(signature.rawBytes) } catch (e: java.security.SignatureException) {
                throw InvalidSignature("Signature is cryptographically invalid", e)
            }
        }
        if (!valid) throw InvalidSignature("Signature is cryptographically invalid")
        return SignatureVerifier.Success
    }
}

/** Verifies ML-DSA signatures through the configured JCA provider, the platform's ML-DSA, or Bouncy Castle. */
internal object MlDsaJcaVerifierProvider : SignatureVerifierProvider {
    override suspend fun verifierFor(algorithm: SignatureAlgorithm, key: PublicKey, config: VerifierConfiguration): SignatureVerifier? {
        if (algorithm !is MlDsaSignatureAlgorithm) return null
        return MlDsaJcaVerifier(algorithm, algorithm.requireMatchingKey(key), config.jvm.v.provider)
    }
}

/** In-memory ML-DSA keys on the JVM and on Android: generation, and signers for [MlDsaPrivateKey]s. */
@OptIn(SignumInternals::class)
internal object MlDsaJcaInMemoryKeys : InMemoryKeysProvider {
    override suspend fun makeEphemeralSigner(config: EphemeralSignerConfiguration): Signer.WithExportableKey? {
        val set = config.mlDsa.v?.parameterSet ?: return null
        val provider = config.jvm.v.provider
        val pair = generateMlDsaKeyPair(set, provider)
        val publicKey = checkNotNull(pair.public.toMlDsaPublicKeyOrNull()) { "Key generation returned a non-ML-DSA key" }
        return MlDsaJvmSigner(pair.private, provider, publicKey)
    }

    override suspend fun createSignerForKey(
        algorithm: SignatureAlgorithm,
        privateKey: PrivateKey.WithPublicKey,
        config: InMemorySignerConfiguration,
    ): Signer.WithExportableKey? {
        if (algorithm !is MlDsaSignatureAlgorithm) return null
        val publicKey = algorithm.requireMatchingKey(privateKey.publicKey)
        if (privateKey !is MlDsaPrivateKey) return null
        val imported = privateKey.toBcMlDsaKey()
        // Indispensable cannot check that the public key belongs to the private key; Bouncy Castle can.
        require(imported.mlDsaPublicKey == publicKey) { "The ML-DSA public key does not match the private key" }
        return MlDsaJvmSigner(imported, config.jvm.v.provider, publicKey)
    }
}

/** Derives ML-DSA public keys with Bouncy Castle, for [MlDsaPrivateKey.WithoutPublicKey.withPublicKey]. */
internal object MlDsaBcPublicKeyDerivation : MlDsaPublicKeyDerivationProvider {
    override fun derivePublicKey(privateKey: MlDsaPrivateKey): MlDsaPublicKey = privateKey.toBcMlDsaKey().mlDsaPublicKey
}

/** Registers the ML-DSA providers shared by the JVM and Android. */
internal fun installJcaMlDsa() {
    ServiceLoader.register<JcaMappingProvider>(MlDsaJcaMapping)
    ServiceLoader.register<SignatureVerifierProvider>(MlDsaJcaVerifierProvider)
    ServiceLoader.register<InMemoryKeysProvider>(MlDsaJcaInMemoryKeys)
    ServiceLoader.register<MlDsaPublicKeyDerivationProvider>(MlDsaBcPublicKeyDerivation)
}
