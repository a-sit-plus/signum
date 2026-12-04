package at.asitplus.signum.supreme.sign.mldsa

import at.asitplus.signum.dsl.JCAProviderRef
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.SelfAttestation
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm
import at.asitplus.signum.supreme.os.JKSSigner
import at.asitplus.signum.supreme.os.JKSSignerConfiguration
import at.asitplus.signum.supreme.os.JKSSigningKeyConfiguration
import at.asitplus.signum.supreme.os.JavaKeyStoreOperationsProvider
import at.asitplus.signum.supreme.sign.SupremeEphemeralJvmSigner
import java.security.KeyPair
import java.security.PrivateKey as JcaPrivateKey

private class MlDsaJksSigner(
    privateKey: JcaPrivateKey,
    provider: JCAProviderRef,
    override val publicKey: MlDsaPublicKey,
    override val alias: String,
    override val attestation: SelfAttestation,
) : SupremeEphemeralJvmSigner(privateKey, provider), JKSSigner {
    private val jcaPrivateKey = privateKey
    override val signatureAlgorithm: MlDsaSignatureAlgorithm = publicKey.signatureAlgorithm
    override fun parseFromJca(bytes: ByteArray): Signature = MlDsaSignature(bytes)

    @SecretExposure
    override suspend fun exportPrivateKey(): PrivateKey.WithPublicKey = jcaPrivateKey.toMlDsaPrivateKey(publicKey)
}

/** Java key store support for `createSigningKey(alias) { mlDsa { } }` on the JVM. */
internal object MlDsaJksOperations : JavaKeyStoreOperationsProvider {
    override suspend fun createKeyPair(config: JKSSigningKeyConfiguration): Pair<SignatureAlgorithm, KeyPair>? {
        val set = config.mlDsa.v?.parameterSet ?: return null
        return MlDsaSignatureAlgorithm[set] to generateMlDsaKeyPair(set, config.provider)
    }

    override suspend fun getJKSSigner(
        jcaPrivateKey: JcaPrivateKey,
        alias: String,
        config: JKSSignerConfiguration,
        attestation: SelfAttestation,
    ): JKSSigner? {
        val key = attestation.certificate.publicKey as? MlDsaPublicKey ?: return null
        val signingKey = if (config.provider == JCAProviderRef.None) {
            // The keystore may hand back a provider-neutral key; Bouncy Castle signs with its own key type.
            val converted = jcaPrivateKey.toBcMlDsaKey() ?: return null
            require(converted.mlDsaPublicKey == key) { "Stored ML-DSA private key does not match the certificate for $alias" }
            converted
        } else jcaPrivateKey
        return MlDsaJksSigner(signingKey, config.provider, key, alias, attestation)
    }
}
