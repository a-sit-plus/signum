package at.asitplus.signum.supreme.sign.mldsa

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.dsl.EphemeralSignerConfiguration
import at.asitplus.signum.dsl.InMemorySignerConfiguration
import at.asitplus.signum.dsl.JCAProviderRef
import at.asitplus.signum.dsl.JCAProviderRefO
import at.asitplus.signum.dsl.jvm
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.JcaMappingProvider
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.redactProviderFailure
import at.asitplus.signum.indispensable.sign.InMemoryKeysProvider
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.signum.supreme.os.JavaKeyStoreOperationsProvider
import org.bouncycastle.jcajce.interfaces.MLDSAPrivateKey
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Provider
import java.security.spec.PKCS8EncodedKeySpec
import java.security.PrivateKey as JcaPrivateKey

/** Provider instance for JVM software ML-DSA. */
internal val mlDsaBouncyCastleProvider: Provider by lazy { BouncyCastleProvider() }

internal actual fun generateMlDsaKeyPair(set: MlDsaParameterSet, provider: JCAProviderRef): KeyPair =
    when (provider) {
        is JCAProviderRef.ByName -> KeyPairGenerator.getInstance(set.jcaName, provider.provider)
        is JCAProviderRefO -> KeyPairGenerator.getInstance(set.jcaName, provider.provider)
        else -> KeyPairGenerator.getInstance(set.jcaName, mlDsaBouncyCastleProvider)
    }.generateKeyPair()

/** Creates signers for [MlDsaJcaPrivateKey]s: `MlDsaSignatureAlgorithm[set].signerFor(key)`. */
internal object MlDsaJvmInMemoryKeys : InMemoryKeysProvider {
    override suspend fun makeEphemeralSigner(config: EphemeralSignerConfiguration): Signer.WithExportableKey? {
        val set = config.mlDsa.v?.parameterSet ?: return null
        val provider = config.jvm.v.provider
        val key = MlDsaJcaPrivateKey.of(generateMlDsaKeyPair(set, provider))
        return MlDsaJvmSigner(key.jcaPrivateKey, provider, key.publicKey)
    }

    override suspend fun createSignerForKey(
        algorithm: SignatureAlgorithm,
        privateKey: PrivateKey.WithPublicKey,
        config: InMemorySignerConfiguration,
    ): Signer.WithExportableKey? {
        if (algorithm !is MlDsaSignatureAlgorithm || privateKey !is MlDsaJcaPrivateKey) return null
        return MlDsaJvmSigner(privateKey.jcaPrivateKey, config.jvm.v.provider, algorithm.requireMatchingKey(privateKey.publicKey))
    }
}

internal object MlDsaJvmPrivateKeyMapping : JcaMappingProvider {
    override fun jcaPrivateKeyToPrivateKey(privateKey: JcaPrivateKey): MlDsaJcaPrivateKey? {
        val key = if (privateKey is MLDSAPrivateKey) privateKey else {
            val algorithm = privateKey.algorithm
            if (!algorithm.equals("ML-DSA", ignoreCase = true) && MlDsaParameterSet.entries.none {
                    algorithm.equals(it.jcaName, ignoreCase = true) || algorithm == it.oid.toString()
                }) return null
            if (!privateKey.format.equals("PKCS#8", ignoreCase = true)) return null
            redactProviderFailure("Cannot import JCA ML-DSA private key") {
                val encoded = checkNotNull(privateKey.encoded)
                KeyFactory.getInstance("ML-DSA", mlDsaBouncyCastleProvider)
                    .generatePrivate(PKCS8EncodedKeySpec(encoded)) as MLDSAPrivateKey
            }
        }
        return MlDsaJcaPrivateKey(key, key.publicKey.toPublicKey() as MlDsaPublicKey)
    }
}

internal actual fun installPlatformMlDsa() {
    installJcaMlDsa(mlDsaBouncyCastleProvider)
    ServiceLoader.register<JcaMappingProvider>(MlDsaJvmPrivateKeyMapping)
    ServiceLoader.register<InMemoryKeysProvider>(MlDsaJvmInMemoryKeys)
    ServiceLoader.register<JavaKeyStoreOperationsProvider>(MlDsaJksOperations)
}
