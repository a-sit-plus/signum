@file:OptIn(ExperimentalForeignApi::class, at.asitplus.signum.SignumInternals::class)

package at.asitplus.signum.supreme.sign

import at.asitplus.awesn1.crypto.X509SignatureValue
import at.asitplus.signum.dsl.*
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.agree.KeyAgreementPublicValue
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.internals.*
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.memScoped
import platform.CoreFoundation.CFRelease
import platform.Foundation.NSData
import platform.Security.*

/** [Signer.WithExportableKey] holding an in-memory SecKey. Signatures are produced using the Security framework. */
sealed class SupremeIosEphemeralSigner(internal val privateKey: OwnedCFValue<SecKeyRef>) : Signer.WithExportableKey {
    final override val mayRequireUserUnlock: Boolean get() = false
    final override suspend fun sign(data: SignatureInput) = SignatureResult.make {
        val (algorithm, input) = secKeySigningInput(signatureAlgorithm, publicKey, data)
        val signatureBytes = corecall {
            SecKeyCreateSignature(privateKey.value, algorithm, input.giveToCF(), error)
        }.takeFromCF<NSData>().toByteArray()
        return@make parseSignature(signatureBytes)
    }

    /** Parses the signature bytes returned by the Security framework into the algorithm's [Signature] type. */
    protected abstract fun parseSignature(signatureBytes: ByteArray): Signature

    class EC internal constructor(
        privateKey: OwnedCFValue<SecKeyRef>, override val publicKey: EcdsaPublicKey,
        override val signatureAlgorithm: EcdsaAlgorithm
    ) : SupremeIosEphemeralSigner(privateKey), ExportableECDSASigner {
        @SecretExposure
        override suspend fun exportPrivateKey() =
            privateKey.value.toPrivateKey() as EcdsaPrivateKey.WithPublicKey

        override fun parseSignature(signatureBytes: ByteArray) =
            EcdsaSignature.fromAsn1(X509SignatureValue(signatureBytes)).withCurve(publicKey.curve)

        override suspend fun keyAgreement(publicValue: KeyAgreementPublicValue.ECDH): ByteArray {
            val peer = publicValue.asPublicKey()
            if (!peer.curve.isBuiltIn) throw UnsupportedCryptoException("iOS ECDH does not support curve ${peer.curve.name}")
            require(peer.curve === publicKey.curve) { "ECDH peer curve ${peer.curve.name} does not match local curve ${publicKey.curve.name}" }
            return corecall {
                SecKeyCopyKeyExchangeResult(
                    privateKey.value,
                    kSecKeyAlgorithmECDHKeyExchangeStandard,
                    peer.toSecKey().value,
                    parameters = null,
                    error
                )
            }.takeFromCF<NSData>().toByteArray()
        }
    }

    class RSA internal constructor(
        privateKey: OwnedCFValue<SecKeyRef>, override val publicKey: RsaPublicKey,
        override val signatureAlgorithm: RsaAlgorithm
    ) : SupremeIosEphemeralSigner(privateKey), at.asitplus.signum.indispensable.sign.ExportableRSASigner {
        @SecretExposure
        override suspend fun exportPrivateKey() =
            privateKey.value.toPrivateKey() as RsaPrivateKey

        override fun parseSignature(signatureBytes: ByteArray) =
            RsaSignature.fromAsn1(X509SignatureValue(signatureBytes))
    }
}

/** Built-in [InMemoryKeysProvider] for iOS: generates in-memory SecKeys. Handles EC keys on built-in curves and RSA keys. */
object SupremeIosInMemoryKeysProvider : InMemoryKeysProvider {
    override suspend fun makeEphemeralSigner(config: EphemeralSignerConfiguration): Signer.WithExportableKey? {
        val alg = DSL.options(config.ec, config.rsa) ?: return null
        if (alg is EphemeralEcdsaConfiguration && !alg.curve.isBuiltIn) return null
        if (alg is EphemeralRsaConfiguration && alg.digest !is WellKnownDigest) {
            // fail before generating a key that cannot sign
            val _ = RsaAlgorithm(alg.padding, alg.digest).suitableSecKeyAlgAndFormat
        }
        memScoped {
            val attr = createCFDictionary {
                when (alg) {
                    is EphemeralEcdsaConfiguration -> {
                        kSecAttrKeyType mapsTo kSecAttrKeyTypeEC
                        kSecAttrKeySizeInBits mapsTo alg.curve.requireBuiltIn().coordinateLength.bits.toInt()
                    }

                    is EphemeralRsaConfiguration -> {
                        kSecAttrKeyType mapsTo kSecAttrKeyTypeRSA
                        kSecAttrKeySizeInBits mapsTo alg.bits
                    }
                }
                kSecPrivateKeyAttrs mapsTo cfDictionaryOf(kSecAttrIsPermanent to false)
                kSecPublicKeyAttrs mapsTo cfDictionaryOf(kSecAttrIsPermanent to false)
            }
            val privateKey = corecall {
                SecKeyCreateRandomKey(attr, error)
            }.adopt()
            val pubkeyBytes = SecKeyCopyPublicKey(privateKey.value).also { defer { CFRelease(it) } }
                .let {
                    corecall {
                        SecKeyCopyExternalRepresentation(it, error)
                    }
                }.takeFromCF<NSData>().toByteArray()

            return when (alg) {
                is EphemeralEcdsaConfiguration ->
                    SupremeIosEphemeralSigner.EC(
                        privateKey = privateKey,
                        publicKey = EcdsaPublicKey.fromAnsiX963Bytes(alg.curve.requireBuiltIn(), pubkeyBytes),
                        signatureAlgorithm = EcdsaAlgorithm(alg.digest, alg.curve)
                    )

                is EphemeralRsaConfiguration ->
                    SupremeIosEphemeralSigner.RSA(
                        privateKey = privateKey,
                        publicKey = RsaPublicKey.fromAsn1.PKCS1(pubkeyBytes),
                        signatureAlgorithm = RsaAlgorithm(alg.padding, alg.digest)
                    )

                else -> error("unreachable")
            }
        }
    }

    override suspend fun createSignerForKey(
        algorithm: SignatureAlgorithm,
        privateKey: PrivateKey.WithPublicKey,
        config: InMemorySignerConfiguration
    ): Signer.WithExportableKey? =
        when (algorithm) {
            is EcdsaAlgorithm -> {
                require(privateKey.publicKey is EcdsaPublicKey) { "Trying to use a non-ECDSA private key (${privateKey::class.simpleName}) with $algorithm" }
                if (privateKey !is EcdsaPrivateKey.WithPublicKey) return null
                if (!privateKey.curve.isBuiltIn) return null
                require(algorithm.matchesRequiredCurve(privateKey.curve)) { "ECDSA requires ${algorithm.requiredCurve}, key uses ${privateKey.curve}" }
                val imported = redactProviderFailure("Cannot import EC private key for signing") { privateKey.toSecKey() }
                SupremeIosEphemeralSigner.EC(imported, privateKey.publicKey, algorithm)
            }
            is RsaAlgorithm -> {
                require(privateKey.publicKey is RsaPublicKey) { "Trying to use a non-RSA private key (${privateKey::class.simpleName}) with $algorithm" }
                if (privateKey !is RsaPrivateKey) return null
                val imported = redactProviderFailure("Cannot import RSA private key for signing") { privateKey.toSecKey() }
                SupremeIosEphemeralSigner.RSA(imported, privateKey.publicKey, algorithm)
            }
            else -> null
        }
}
