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
import at.asitplus.signum.supreme.sign.SupremeJVMVerifier
import java.security.PrivateKey as JcaPrivateKey

/**
 * An in-memory ML-DSA signer backed by a JCA private key, on the JVM and on Android.
 * Created by `Signer.Ephemeral { mlDsa { } }` and by `signerFor` with an [MlDsaPrivateKey.WithPublicKey].
 */
class MlDsaJvmSigner internal constructor(
    privateKey: JcaPrivateKey,
    provider: JCAProviderRef,
    override val publicKey: MlDsaPublicKey,
) : SupremeEphemeralJvmSigner(privateKey, provider) {
    private val jcaPrivateKey = privateKey
    override val signatureAlgorithm: MlDsaSignatureAlgorithm = publicKey.signatureAlgorithm
    override fun parseFromJca(bytes: ByteArray): Signature = MlDsaSignature(bytes)

    @SecretExposure
    override suspend fun exportPrivateKey(): MlDsaPrivateKey.WithPublicKey = jcaPrivateKey.toMlDsaPrivateKey(publicKey)
}

private class MlDsaJcaVerifier(
    override val signatureAlgorithm: MlDsaSignatureAlgorithm,
    override val publicKey: MlDsaPublicKey,
    provider: JCAProviderRef,
) : SupremeJVMVerifier(signatureAlgorithm, publicKey, provider) {
    override suspend fun verify(data: SignatureInput, sig: Signature): SignatureVerifier.Success {
        return super.verify(data, signatureAlgorithm.requireValidSignature(sig))
    }
}

/** Verifies ML-DSA signatures through the configured JCA provider, or Bouncy Castle. */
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
