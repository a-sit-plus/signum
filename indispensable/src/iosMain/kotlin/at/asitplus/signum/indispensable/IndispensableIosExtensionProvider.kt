@file:OptIn(ExperimentalForeignApi::class, at.asitplus.signum.SignumInternals::class)

package at.asitplus.signum.indispensable

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.indispensable.sign.asn1
import at.asitplus.signum.internals.*
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.memScoped
import platform.CoreFoundation.CFRelease
import platform.Foundation.NSData
import platform.Security.*

private fun RsaAlgorithm.Parameters.PssPadded.requireSupportedIosPssParameters() {
    val mgf = mgfAlgorithm
    if (!(
        mgf is RsaAlgorithm.Parameters.PssPadded.MaskGenerationFunction.Pkcs1Mgf1 &&
        mgf.digest == this.digest &&
        saltLength.toInt() == digest.outputLength.bytes.toInt() &&
        trailerField == 1
    )) {
        throw UnsupportedCryptoException("iOS supports RSA-PSS only with MGF1 using the signature digest, a salt matching the digest length, and trailer field 1")
    }
}

object IndispensableIosExtensionProvider : IosMappingProvider {
    override fun signatureAlgorithmToSecKeyAlgorithm(algorithm: SignatureAlgorithm) = when (algorithm) {
        is EcdsaAlgorithm -> if (algorithm.requiredCurve?.isBuiltIn == false) null else {
            when (algorithm.digest) {
                Digest.SHA1 -> kSecKeyAlgorithmECDSASignatureMessageX962SHA1
                Digest.SHA256 -> kSecKeyAlgorithmECDSASignatureMessageX962SHA256
                Digest.SHA384 -> kSecKeyAlgorithmECDSASignatureMessageX962SHA384
                Digest.SHA512 -> kSecKeyAlgorithmECDSASignatureMessageX962SHA512
                null -> throw UnsupportedCryptoException("Raw signing is not supported on iOS")
                else -> throw UnsupportedCryptoException("Unknown digest ${algorithm.digest} is unsupported on iOS")
            }
        }

        is RsaAlgorithm -> {
            when (val params = algorithm.parameters) {
                is RsaAlgorithm.Parameters.PssPadded -> when (val digest = params.also {
                    it.requireSupportedIosPssParameters()
                }.digest) {
                    Digest.SHA1 -> kSecKeyAlgorithmRSASignatureMessagePSSSHA1
                    Digest.SHA256 -> kSecKeyAlgorithmRSASignatureMessagePSSSHA256
                    Digest.SHA384 -> kSecKeyAlgorithmRSASignatureMessagePSSSHA384
                    Digest.SHA512 -> kSecKeyAlgorithmRSASignatureMessagePSSSHA512
                    else -> throw UnsupportedCryptoException("Digest $digest is unsupported on iOS")
                }

                is RsaAlgorithm.Parameters.Pkcs1Padded -> when (val digest = params.digest) {
                    Digest.SHA1 -> kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA1
                    Digest.SHA256 -> kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256
                    Digest.SHA384 -> kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA384
                    Digest.SHA512 -> kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA512
                    else -> throw UnsupportedCryptoException("Digest $digest is unsupported on iOS")
                }
            }
        }

        else -> throw UnsupportedCryptoException("Algorithm $this is unknown")
    }

    override fun signatureAlgorithmToSecKeyAlgorithmPreHashed(algorithm: SignatureAlgorithm) = when (algorithm) {
        is EcdsaAlgorithm -> if (algorithm.requiredCurve?.isBuiltIn == false) null else {
            when (algorithm.digest) {
                Digest.SHA1 -> kSecKeyAlgorithmECDSASignatureDigestX962SHA1
                Digest.SHA256 -> kSecKeyAlgorithmECDSASignatureDigestX962SHA256
                Digest.SHA384 -> kSecKeyAlgorithmECDSASignatureDigestX962SHA384
                Digest.SHA512 -> kSecKeyAlgorithmECDSASignatureDigestX962SHA512
                null -> throw UnsupportedCryptoException("Raw signing is not supported on iOS")
                else -> throw UnsupportedCryptoException("Unknown digest ${algorithm.digest} is unsupported on iOS")
            }
        }

        is RsaAlgorithm -> {
            when (val params = algorithm.parameters) {
                is RsaAlgorithm.Parameters.PssPadded -> when (val digest = params.also {
                    it.requireSupportedIosPssParameters()
                }.digest) {
                    Digest.SHA1 -> kSecKeyAlgorithmRSASignatureDigestPSSSHA1
                    Digest.SHA256 -> kSecKeyAlgorithmRSASignatureDigestPSSSHA256
                    Digest.SHA384 -> kSecKeyAlgorithmRSASignatureDigestPSSSHA384
                    Digest.SHA512 -> kSecKeyAlgorithmRSASignatureDigestPSSSHA512
                    else -> throw UnsupportedCryptoException("Digest $digest is unsupported on iOS")
                }

                is RsaAlgorithm.Parameters.Pkcs1Padded -> when (val digest = params.digest) {
                    Digest.SHA1 -> kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA1
                    Digest.SHA256 -> kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA256
                    Digest.SHA384 -> kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA384
                    Digest.SHA512 -> kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA512
                    else -> throw UnsupportedCryptoException("Digest $digest is unsupported on iOS")
                }
            }
        }

        else -> throw UnsupportedCryptoException("Algorithm $this is unknown")
    }

    override fun parseSignatureBytes(algorithm: SignatureAlgorithm, sigBytes: ByteArray) = when (algorithm) {
        is EcdsaAlgorithm ->
            if (algorithm.requiredCurve?.isBuiltIn == false) null else EcdsaSignature.fromRawSignatureValue(sigBytes)
        is RsaAlgorithm -> RsaSignature.fromRawSignatureValue(sigBytes)
        else -> null
    }

    override fun getSignatureBytes(signature: Signature): ByteArray? = when (signature) {
        is EcdsaSignature, is RsaSignature -> signature.asn1.toRepresentation().rawBytes
        else -> null
    }

    override fun publicKeyToSecKey(key: PublicKey): OwnedCFValue<SecKeyRef>? {
        val (keyType, keyBytes) = when (key) {
            is EcdsaPublicKey -> {
                if (!key.curve.isBuiltIn) return null
                Pair(kSecAttrKeyTypeECSECPrimeRandom, key.iosEncoded)
            }
            is RsaPublicKey -> Pair(kSecAttrKeyTypeRSA, key.iosEncoded)
            else -> return null
        }
        memScoped {
            val attr = cfDictionaryOf(
                kSecAttrKeyClass to kSecAttrKeyClassPublic,
                kSecAttrKeyType to keyType)
            return corecall {
                SecKeyCreateWithData(keyBytes.toNSData().giveToCF(), attr, error)
            }.adopt()
        }
    }

    override fun secKeyToPublicKey(key: SecKeyRef): PublicKey? {
        memScoped {
            val keyType = corecall {
                SecKeyCopyAttributes(key).also { defer { CFRelease(it) } }
            }.getAndTake<String>(kSecAttrKeyType)
            val ctor = when (keyType) {
                kSecAttrKeyTypeRSA.toKotlinString() -> { bytes: ByteArray -> RsaPublicKey.fromAsn1.PKCS1(bytes) }
                kSecAttrKeyTypeECSECPrimeRandom.toKotlinString() -> { bytes ->
                    EcdsaPublicKey.fromAnsiX963Bytes(
                        src = bytes,
                        curve = ECCurve.fromIosEncodedPublicKeyLength(bytes.size)
                            ?: throw UnsupportedCryptoException("Unknown curve in iOS raw key"))
                }
                else -> return null
            }
            return ctor(corecall {
                SecKeyCopyExternalRepresentation(key, error)
            }.takeFromCF<NSData>().toByteArray())
        }
    }

    @OptIn(SecretExposure::class)
    override fun privateKeyToSecKey(key: PrivateKey.WithPublicKey): OwnedCFValue<SecKeyRef>? {
        memScoped {
            val (keyType, keySize, keyBytes) = when (key) {
                is EcdsaPrivateKey.WithPublicKey -> {
                    if (!key.curve.isBuiltIn) return null
                    val bytes = redactProviderFailure("Cannot encode iOS EC private key") { key.publicKey.iosEncoded + key.privateKeyBytes }
                    Triple(kSecAttrKeyTypeECSECPrimeRandom, key.curve.coordinateLength.bits.toInt(), bytes)
                }
                is RsaPrivateKey -> {
                    val bytes = redactProviderFailure("Cannot encode iOS RSA private key") { key.asn1.pkcs1.toDer() }
                    Triple(kSecAttrKeyTypeRSA, key.publicKey.bits.number.toInt(), bytes)
                }
                else -> return null
            }
            val attr = createCFDictionary {
                kSecAttrKeyClass mapsTo kSecAttrKeyClassPrivate
                kSecPrivateKeyAttrs mapsTo cfDictionaryOf(kSecAttrIsPermanent to false)
                kSecAttrKeyType mapsTo keyType
                kSecAttrKeySizeInBits mapsTo keySize
            }
            return redactProviderFailure("Cannot import iOS private key") {
                corecall { SecKeyCreateWithData(keyBytes.toNSData().giveToCF(), attr, error) }.adopt()
            }
        }
    }

    override fun secKeyToPrivateKey(key: SecKeyRef): PrivateKey.WithPublicKey? {
        memScoped {
            val keyType = corecall {
                SecKeyCopyAttributes(key).also { defer { CFRelease(it) } }
            }.getAndTake<String>(kSecAttrKeyType)
            val ctor: ((ByteArray)-> PrivateKey.WithPublicKey) = when (keyType) {
                kSecAttrKeyTypeRSA.toKotlinString() ->
                    { bytes: ByteArray -> RsaPrivateKey.fromAsn1.PKCS1(bytes) }
                kSecAttrKeyTypeECSECPrimeRandom.toKotlinString() ->
                    EcdsaPrivateKey::iosDecodeInternal
                else -> return null
            }
            val bytes = corecall {
                SecKeyCopyExternalRepresentation(key, error)
            }.takeFromCF<NSData>().toByteArray()
            return redactProviderFailure("Cannot decode iOS private key") { ctor(bytes) }
        }
    }
}
