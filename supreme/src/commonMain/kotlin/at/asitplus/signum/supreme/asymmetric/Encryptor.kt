package at.asitplus.signum.supreme.asymmetric

import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.asymmetric.AsymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.sign.RsaPublicKey
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.DSL


/** Encrypts data using an asymmetric public key. Obtain an instance using [encryptorFor]. */
sealed interface Encryptor {
    /** The asymmetric encryption algorithm this encryptor implements. */
    val algorithm: AsymmetricEncryptionAlgorithm
    /** The public key used for encryption. */
    val publicKey: PublicKey

    /**
     * Encrypts [data].
     *
     * @throws IllegalArgumentException if [data] is longer than the key's modulus
     */
    @Throws(Throwable::class)
    suspend fun encrypt(data: ByteArray): ByteArray


    /** An [Encryptor] for RSA. */
    sealed class RSA(
        final override val algorithm: AsymmetricEncryptionAlgorithm.RSA,
        final override val publicKey: RsaPublicKey
    ) : Encryptor
}


/** data is guaranteed to be in RAW_BYTES format. failure should throw. */
internal expect fun encryptRSAImpl(
    algorithm: AsymmetricEncryptionAlgorithm.RSA,
    publicKey: RsaPublicKey,
    data: ByteArray,
    config: PlatformEncryptorConfiguration
): ByteArray

/** RSA [Encryptor] backed by the platform's cryptographic library. Obtain an instance using [encryptorFor]. */
class PlatformRSAEncryptor
internal constructor(
    algorithm: AsymmetricEncryptionAlgorithm.RSA, publicKey: RsaPublicKey,
    configure: ConfigurePlatformEncryptor
) : Encryptor.RSA(algorithm, publicKey) {

    private val config = DSL.resolve(::PlatformEncryptorConfiguration, configure)

    override suspend fun encrypt(data: ByteArray): ByteArray {
        require(data.size.toUInt() * 8u <= publicKey.n.bitLength())
        return encryptRSAImpl(algorithm, publicKey, data, config)
    }
}

/**
 * Obtains an [Encryptor] for this algorithm using [publicKey].
 *
 * @throws IllegalArgumentException if [publicKey] does not match this algorithm
 * @throws at.asitplus.signum.UnsupportedCryptoException if this algorithm is not supported
 * @see PlatformEncryptorConfiguration
 */
suspend fun AsymmetricEncryptionAlgorithm.encryptorFor(
    publicKey: PublicKey,
    config: ConfigurePlatformEncryptor = null
) = encryptorForImpl(publicKey, config)

private fun AsymmetricEncryptionAlgorithm.encryptorForImpl(
    publicKey: PublicKey,
    config: ConfigurePlatformEncryptor
): Encryptor =
    when (this) {
        is AsymmetricEncryptionAlgorithm.RSA -> PlatformRSAEncryptor(
            this,
            publicKey.let { require(it is RsaPublicKey);it },
            config
        )
        else -> throw UnsupportedCryptoException("Unsupported asymmetric encryption algorithm: $this")
    }

/**
 * Obtains an RSA [Encryptor] for this algorithm using [publicKey].
 *
 * @see PlatformEncryptorConfiguration
 */
suspend fun AsymmetricEncryptionAlgorithm.RSA.encryptorFor(
    publicKey: RsaPublicKey,
    config: ConfigurePlatformEncryptor = null
) = encryptorForImpl(publicKey, config)
