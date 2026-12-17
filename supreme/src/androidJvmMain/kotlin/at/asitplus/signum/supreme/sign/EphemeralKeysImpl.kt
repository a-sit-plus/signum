@file:OptIn(at.asitplus.signum.SignumInternals::class)

package at.asitplus.signum.supreme.sign

import at.asitplus.signum.dsl.EphemeralEcdsaConfiguration
import at.asitplus.signum.dsl.EphemeralRsaConfiguration
import at.asitplus.signum.dsl.EphemeralSignerConfiguration
import at.asitplus.signum.dsl.InMemorySignerConfiguration
import at.asitplus.signum.dsl.JCAProviderRef
import at.asitplus.signum.dsl.JCAProviderRefO
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.jvm
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureInput
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaPublicKey
import at.asitplus.signum.internals.ImplementationError
import at.asitplus.signum.dsl.DSL
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.agree.KeyAgreementPublicValue
import at.asitplus.signum.indispensable.sign.ExportableECDSASigner
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.InMemoryKeysProvider
import at.asitplus.signum.indispensable.sign.RsaSignature
import at.asitplus.signum.indispensable.sign.SignatureResult
import at.asitplus.signum.indispensable.sign.Signer
import java.security.KeyPairGenerator
import java.security.PrivateKey as JCAPrivateKey
import java.security.Signature as JCASignature
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.RSAPrivateKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.RSAKeyGenParameterSpec
import javax.crypto.KeyAgreement

/** [Signer.WithExportableKey] holding a JCA private key. Base of ephemeral signers and of [at.asitplus.signum.supreme.os.JKSSigner]s. Signatures are produced using the JCA. */
abstract class SupremeEphemeralJvmSigner (internal val privateKey: JCAPrivateKey, protected val provider: JCAProviderRef) : Signer.WithExportableKey {
    override val mayRequireUserUnlock = false
    override suspend fun sign(data: SignatureInput) = SignatureResult.make {
        val input = data.checkedForDigestlessEcdsa(signatureAlgorithm, publicKey)
        if (input.format != null) {
            require (input.format == signatureAlgorithm.preHashedSignatureFormat)
            { "Pre-hashed data (format ${input.format}) unsupported for algorithm $signatureAlgorithm" }
        }
        val (jcaSignature, toSign) = jcaSigningInput(input)
        jcaSignature.run {
            initSign(privateKey)
            toSign.data.forEach { update(it) }
            sign().let(::parseFromJca)
        }
    }

    /**
     * The JCA instance that signs [input], and what to pass to it. The JCA combines ECDSA with its own digests only, so
     * ECDSA over any other digest hashes [input] through the digest providers and signs the result.
     */
    private suspend fun jcaSigningInput(input: SignatureInput): Pair<JCASignature, SignatureInput> {
        if (input.format != null) return signatureAlgorithm.getJCASignatureInstancePreHashed(provider) to input
        return try {
            signatureAlgorithm.getJCASignatureInstance(provider) to input
        } catch (x: UnsupportedCryptoException) {
            val digest = (signatureAlgorithm as? EcdsaAlgorithm)?.digest
            if (digest == null || digest is WellKnownDigest) throw x
            signatureAlgorithm.getJCASignatureInstancePreHashed(provider) to input.convertTo(digest)
        }
    }

    /** Parses the signature bytes returned by the JCA into the algorithm's [Signature] type. */
    protected abstract fun parseFromJca(bytes: ByteArray): Signature

    open class EC internal constructor (privateKey: JCAPrivateKey, provider: JCAProviderRef,
                                        override val publicKey: EcdsaPublicKey, override val signatureAlgorithm: EcdsaAlgorithm
    )
        : SupremeEphemeralJvmSigner(privateKey, provider), ExportableECDSASigner {

        override fun parseFromJca(bytes: ByteArray) =
            EcdsaSignature.fromRawSignatureValue(bytes).withCurve(publicKey.curve)

        @SecretExposure
        final override suspend fun exportPrivateKey() = (privateKey as ECPrivateKey).toPrivateKey()

        override suspend fun keyAgreement(publicValue: KeyAgreementPublicValue.ECDH): ByteArray =
            run {
            val peer = publicValue.asPublicKey()
            if (!peer.curve.isBuiltIn) throw UnsupportedCryptoException("JVM ECDH does not support curve ${peer.curve.name}")
            require(peer.curve === publicKey.curve) { "ECDH peer curve ${peer.curve.name} does not match local curve ${publicKey.curve.name}" }
            when (provider) {
                is JCAProviderRef.ByName -> KeyAgreement.getInstance("ECDH", provider.provider)
                is JCAProviderRefO -> KeyAgreement.getInstance("ECDH", provider.provider)
                is JCAProviderRef.None -> KeyAgreement.getInstance("ECDH")
                else -> throw ImplementationError("invalid JCAProvider ref")
            }.run {
                init(privateKey)
                doPhase(peer.toJcaPublicKey(), true)
                generateSecret()
            }
            }
    }

    open class RSA internal constructor (privateKey: JCAPrivateKey, provider: JCAProviderRef,
                                         override val publicKey: RsaPublicKey, override val signatureAlgorithm: RsaAlgorithm
    )
        : SupremeEphemeralJvmSigner(privateKey, provider), at.asitplus.signum.indispensable.sign.ExportableRSASigner {

        override fun parseFromJca(bytes: ByteArray) = RsaSignature.fromRawSignatureValue(bytes)

        @SecretExposure
        final override suspend fun exportPrivateKey() = (privateKey as RSAPrivateKey).toPrivateKey()
    }
}

internal fun getKPGInstance(alg: String, provider: JCAProviderRef) =
    when (provider) {
        is JCAProviderRef.ByName -> KeyPairGenerator.getInstance(alg, provider.provider)
        is JCAProviderRefO -> KeyPairGenerator.getInstance(alg, provider.provider)
        is JCAProviderRef.None -> KeyPairGenerator.getInstance(alg)
        else -> throw ImplementationError("invalid JCAProvider ref")
    }

/** Built-in [InMemoryKeysProvider] for JVM and Android: generates and wraps in-memory keys using the JCA. Handles EC keys on built-in curves and RSA keys. */
object SupremeJVMInMemoryKeysProvider : InMemoryKeysProvider {
    override suspend fun makeEphemeralSigner(config: EphemeralSignerConfiguration) : SupremeEphemeralJvmSigner? =
        when (val alg = DSL.options(config.ec, config.rsa)) {
            is EphemeralEcdsaConfiguration ->
                if (!alg.curve.isBuiltIn) null else
                getKPGInstance("EC", config.jvm.v.provider).run {
                    val curveName = checkNotNull(IndispensableJcaExtensionProvider.jcaNameForCurve(alg.curve))
                    initialize(ECGenParameterSpec(curveName))
                    generateKeyPair()
                }.let { pair ->
                    SupremeEphemeralJvmSigner.EC(
                        privateKey = pair.private, provider = config.jvm.v.provider,
                        publicKey = pair.public.toPublicKey() as EcdsaPublicKey,
                        signatureAlgorithm = EcdsaAlgorithm(alg.digest, alg.curve))
                }
            is EphemeralRsaConfiguration -> {
                val algorithm = RsaAlgorithm(alg.padding, alg.digest)
                // fail before generating a key that cannot sign
                if (alg.digest !is WellKnownDigest) { val _ = algorithm.getJCASignatureInstance(config.jvm.v.provider) }
                getKPGInstance("RSA", config.jvm.v.provider).run {
                    initialize(RSAKeyGenParameterSpec(alg.bits, RSAKeyGenParameterSpec.F4))
                    generateKeyPair()
                }.let { pair ->
                    SupremeEphemeralJvmSigner.RSA(
                        privateKey = pair.private, provider = config.jvm.v.provider,
                        publicKey = pair.public.toPublicKey() as RsaPublicKey,
                        signatureAlgorithm = algorithm)
                }
            }
            else -> null
        }

    override suspend fun createSignerForKey(
        algorithm: SignatureAlgorithm,
        privateKey: PrivateKey.WithPublicKey,
        config: InMemorySignerConfiguration
    ): Signer.WithExportableKey? =
        when (algorithm) {
            is RsaAlgorithm -> {
                require(privateKey.publicKey is RsaPublicKey) { "Trying to use a non-RSA private key (${privateKey::class.simpleName}) with $algorithm" }
                if (privateKey !is at.asitplus.signum.indispensable.sign.RsaPrivateKey) return null
                val imported = redactProviderFailure("Cannot import RSA private key for signing") { privateKey.toJcaPrivateKey() }
                return SupremeEphemeralJvmSigner.RSA(imported, config.jvm.v.provider, privateKey.publicKey, algorithm)
            }
            is EcdsaAlgorithm -> {
                require(privateKey.publicKey is EcdsaPublicKey) { "Trying to use a non-ECDSA private key (${privateKey::class.simpleName}) with $algorithm" }
                if (privateKey !is EcdsaPrivateKey.WithPublicKey) return null
                if (!privateKey.curve.isBuiltIn) return null
                require(algorithm.matchesRequiredCurve(privateKey.curve)) { "ECDSA requires ${algorithm.requiredCurve}, key uses ${privateKey.curve}" }
                val imported = redactProviderFailure("Cannot import EC private key for signing") { privateKey.toJcaPrivateKey() }
                return SupremeEphemeralJvmSigner.EC(imported, config.jvm.v.provider, privateKey.publicKey, algorithm)
            }
            else -> null
        }
}
