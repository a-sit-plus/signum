@file:OptIn(ExperimentalForeignApi::class)

package at.asitplus.signum.indispensable

import at.asitplus.signum.internals.*
import at.asitplus.signum.HazardousMaterials
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.asymmetric.AsymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureInputFormat
import at.asitplus.signum.indispensable.sign.SpecializedSignatureAlgorithm
import kotlinx.cinterop.ExperimentalForeignApi
import platform.Security.*

/** The [SecKeyAlgorithm] corresponding to this encryption algorithm. */
val AsymmetricEncryptionAlgorithm.secKeyAlgorithm: SecKeyAlgorithm get() = when (this) {
    is AsymmetricEncryptionAlgorithm.RSA -> when(padding){
        at.asitplus.signum.indispensable.asymmetric.RSAPadding.OAEP.SHA1 -> kSecKeyAlgorithmRSAEncryptionOAEPSHA1
        at.asitplus.signum.indispensable.asymmetric.RSAPadding.OAEP.SHA256 -> kSecKeyAlgorithmRSAEncryptionOAEPSHA256
        at.asitplus.signum.indispensable.asymmetric.RSAPadding.OAEP.SHA384 -> kSecKeyAlgorithmRSAEncryptionOAEPSHA384
        at.asitplus.signum.indispensable.asymmetric.RSAPadding.OAEP.SHA512 -> kSecKeyAlgorithmRSAEncryptionOAEPSHA512
        @OptIn(HazardousMaterials::class)
        at.asitplus.signum.indispensable.asymmetric.RSAPadding.PKCS1 -> kSecKeyAlgorithmRSAEncryptionPKCS1
        @OptIn(HazardousMaterials::class)
        at.asitplus.signum.indispensable.asymmetric.RSAPadding.NONE -> kSecKeyAlgorithmRSAEncryptionRaw
    } ?: throw UnsupportedCryptoException("Unavailable iOS RSA padding $padding")
    else -> throw UnsupportedCryptoException("Unsupported iOS asymmetric encryption algorithm $this")
}

interface IosMappingProvider {
    /** Converts a SignatureAlgorithm to its SecKeyAlgorithm equivalent */
    fun signatureAlgorithmToSecKeyAlgorithm(algorithm: SignatureAlgorithm): SecKeyAlgorithm? { return null }
    /** Converts a SignatureAlgorithm to its pre-hashed SecKeyAlgorithm equivalent.
     *    Only considered if [algorithm.preHashedSignatureFormat][SignatureAlgorithm.preHashedSignatureFormat] is not `null`. */
    fun signatureAlgorithmToSecKeyAlgorithmPreHashed(algorithm: SignatureAlgorithm): SecKeyAlgorithm? { return null }

    /** Should parse the signature bytes produced by [SecKeyCreateSignature] when using the algorithm returned by
     * [signatureAlgorithmToSecKeyAlgorithm] into a [Signature]. */
    fun parseSignatureBytes(algorithm: SignatureAlgorithm, sigBytes: ByteArray): Signature? { return null }
    /** Should produce the signature bytes expected by [SecKeyVerifySignature] when using the algorithm returned by
     * [signatureAlgorithmToSecKeyAlgorithm]. */
    fun getSignatureBytes(signature: Signature): ByteArray? { return null }
    /** Converts a CommonCrypto SecKeyRef to a PublicKey */
    fun secKeyToPublicKey(key: SecKeyRef): PublicKey? { return null }
    /** Converts a PublicKey to a CommonCrypto SecKeyRef */
    fun publicKeyToSecKey(key: PublicKey): OwnedCFValue<SecKeyRef>? { return null }
    /** Converts a CommonCrypto SecKeyRef to a PrivateKey, if possible */
    fun secKeyToPrivateKey(key: SecKeyRef): PrivateKey.WithPublicKey? { return null }
    /** Converts a PrivateKey to a CommonCrypto SecKeyRef */
    fun privateKeyToSecKey(key: PrivateKey.WithPublicKey): OwnedCFValue<SecKeyRef>? { return null }
}

/**
 * Maps this algorithm to its iOS Security framework equivalent.
 *
 * RSA-PSS is supported only when MGF1 uses the signature digest, the salt length equals the digest output length,
 * and the trailer field is `1`.
 *
 * @throws UnsupportedCryptoException if the algorithm cannot be represented by an iOS [SecKeyAlgorithm].
 */
val SignatureAlgorithm.secKeyAlgorithm: SecKeyAlgorithm get() =
    ServiceLoader.load<IosMappingProvider>()
        .get(this, IosMappingProvider::signatureAlgorithmToSecKeyAlgorithm)

/** The [SecKeyAlgorithm] corresponding to `algorithm`. */
val SpecializedSignatureAlgorithm.secKeyAlgorithm get() = this.algorithm.secKeyAlgorithm

/**
 * Maps this algorithm to its pre-hashed iOS Security framework equivalent.
 *
 * RSA-PSS is supported only when MGF1 uses the signature digest, the salt length equals the digest output length,
 * and the trailer field is `1`.
 *
 * @throws UnsupportedCryptoException if the algorithm cannot be represented by an iOS [SecKeyAlgorithm].
 */
val SignatureAlgorithm.secKeyAlgorithmPreHashed: SecKeyAlgorithm get() =
    ServiceLoader.load<IosMappingProvider>()
        .get(this, IosMappingProvider::signatureAlgorithmToSecKeyAlgorithmPreHashed)

/** The [SecKeyAlgorithm] corresponding to `algorithm` for pre-hashed data. */
val SpecializedSignatureAlgorithm.secKeyAlgorithmPreHashed get() = this.algorithm.secKeyAlgorithmPreHashed

/** On iOS, pre-hashing is recommended when possible, because the digest methods take a sequence well, while the
 * signature methods do not. This returns a suitable pre-hashed algorithm+format combination if available. If not,
 * it returns the algorithm without pre-hashing. */
val SignatureAlgorithm.suitableSecKeyAlgAndFormat get(): Pair<SecKeyAlgorithm, SignatureInputFormat> {
    val phFormat = preHashedSignatureFormat
    // the pre-hashed mapping is optional: only its absence (every provider declined) falls back to plain signing;
    // a terminal mapping failure propagates
    val phAlg = if (phFormat == null) null else try {
        secKeyAlgorithmPreHashed
    } catch (_: UnsupportedCryptoException) {
        null
    }
    return when {
        (phAlg != null && phFormat != null) -> Pair(phAlg, phFormat)
        else -> Pair(secKeyAlgorithm, null)
    }
}

/** Produces signature bytes that match the algorithms returned by [suitableSecKeyAlgAndFormat] etc. */
val Signature.secKeySignature get() =
    ServiceLoader.load<IosMappingProvider>()
        .get(this, IosMappingProvider::getSignatureBytes)

@Deprecated("Renamed", replaceWith = ReplaceWith("this.secKeySignature"))
val Signature.iosEncoded get() = this.secKeySignature

/** Parses the signature bytes produced by the algorithms from [suitableSecKeyAlgAndFormat] etc. */
fun SignatureAlgorithm.parseSecKeySignature(sigBytes: ByteArray) =
    ServiceLoader.load<IosMappingProvider>()
        .get(this) { parseSignatureBytes(it, sigBytes) }

/** @see SignatureAlgorithm.parseSecKeySignature */
fun SpecializedSignatureAlgorithm.parseSecKeySignature(sigBytes: ByteArray) =
    this.algorithm.parseSecKeySignature(sigBytes)

/** Converts this key to a [SecKeyRef], as determined by the loaded [IosMappingProvider]s. */
fun PublicKey.toSecKey() =
    ServiceLoader.load<IosMappingProvider>()
        .get(this, IosMappingProvider::publicKeyToSecKey)

/** Converts this [SecKeyRef] to a [PublicKey], as determined by the loaded [IosMappingProvider]s. */
fun SecKeyRef?.toPublicKey() =
    ServiceLoader.load<IosMappingProvider>()
        .get(this!!) { secKeyToPublicKey(it) }

/** Converts this privateKey into a [SecKeyRef], making it usable on iOS */
fun PrivateKey.WithPublicKey.toSecKey() =
    ServiceLoader.load<IosMappingProvider>()
        .get(this) { privateKeyToSecKey(it) }

/** Converts this [SecKeyRef] to a [PrivateKey.WithPublicKey], as determined by the loaded [IosMappingProvider]s. */
fun SecKeyRef?.toPrivateKey() =
    ServiceLoader.load<IosMappingProvider>()
        .get(this!!) { secKeyToPrivateKey(it) }

@Deprecated("Use toPublicKey() instead", ReplaceWith("this.toPublicKey()", "at.asitplus.signum.indispensable.toPublicKey"))
fun SecKeyRef?.toCryptoPublicKey(): PublicKey = toPublicKey()

@Deprecated("Use toPrivateKey() instead", ReplaceWith("this.toPrivateKey()", "at.asitplus.signum.indispensable.toPrivateKey"))
fun SecKeyRef?.toCryptoPrivateKey(): PrivateKey.WithPublicKey = toPrivateKey()
