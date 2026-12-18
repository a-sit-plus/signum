package at.asitplus.signum.supreme.asymmetric

import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.asymmetric.AsymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.sign.RsaPrivateKey
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.DSL
import at.asitplus.signum.dsl.DSLConfigureFn


/** Decrypts data using an asymmetric private key. Obtain an instance using [decryptorFor]. */
sealed interface Decryptor {
    /** The asymmetric encryption algorithm this decryptor implements. */
    val algorithm: AsymmetricEncryptionAlgorithm
    /** The private key used for decryption. */
    val privateKey: PrivateKey

    /**
     * Decrypts [data].
     *
     * @throws IllegalArgumentException if [data] is longer than the key's modulus
     */
    @Throws(Throwable::class)
    suspend fun decrypt(data: ByteArray): ByteArray


    /** A [Decryptor] for RSA. */
    sealed class RSA(
        final override val algorithm: AsymmetricEncryptionAlgorithm.RSA,
        final override val privateKey: at.asitplus.signum.indispensable.sign.RsaPrivateKey
    ) : Decryptor
}

/** Platform-specific configuration of a [Decryptor]. */
expect class PlatformDecryptorConfiguration internal constructor() : DSL.Data
/** DSL configuration function for [PlatformDecryptorConfiguration]. */
typealias ConfigurePlatformDecryptor = DSLConfigureFn<PlatformDecryptorConfiguration>
/** Platform-specific configuration of an [Encryptor]. */
expect class PlatformEncryptorConfiguration internal constructor() : DSL.Data
/** DSL configuration function for [PlatformEncryptorConfiguration]. */
typealias ConfigurePlatformEncryptor = DSLConfigureFn<PlatformEncryptorConfiguration>


/** data is guaranteed to be in RAW_BYTES format. failure should throw. */
internal expect suspend fun decryptRSAImpl(
    algorithm: AsymmetricEncryptionAlgorithm.RSA,
    privateKey: RsaPrivateKey,
    data: ByteArray,
    config: PlatformDecryptorConfiguration
): ByteArray

/** RSA [Decryptor] backed by the platform's cryptographic library. Obtain an instance using [decryptorFor]. */
class PlatformRSADecryptor
internal constructor(
    algorithm: AsymmetricEncryptionAlgorithm.RSA, privateKey: RsaPrivateKey,
    configure: ConfigurePlatformDecryptor
) : Decryptor.RSA(algorithm, privateKey) {

    private val config = DSL.resolve(::PlatformDecryptorConfiguration, configure)


    override suspend fun decrypt(data: ByteArray): ByteArray {
        require(data.size.toUInt() * 8u <= privateKey.publicKey.n.bitLength())
        return decryptRSAImpl(algorithm, privateKey, data, config)
    }
}

/**
 * Obtains a [Decryptor] for this algorithm using [privateKey].
 *
 * @throws IllegalArgumentException if [privateKey] does not match this algorithm
 * @throws at.asitplus.signum.UnsupportedCryptoException if this algorithm is not supported
 * @see PlatformDecryptorConfiguration
 */
suspend fun AsymmetricEncryptionAlgorithm.decryptorFor(
    privateKey: PrivateKey,
    configure: ConfigurePlatformDecryptor = null
) = decryptorForImpl(privateKey, configure)

private fun AsymmetricEncryptionAlgorithm.decryptorForImpl(
    privateKey: PrivateKey, configure: ConfigurePlatformDecryptor,
): Decryptor =
    when (this) {
        is AsymmetricEncryptionAlgorithm.RSA -> PlatformRSADecryptor(
            this,
            privateKey.let { require(it is RsaPrivateKey);it },
            configure
        )
        else -> throw UnsupportedCryptoException("Unsupported asymmetric encryption algorithm: $this")
    }
/**
 * Obtains an RSA [Decryptor] for this algorithm using [privateKey].
 *
 * @see PlatformDecryptorConfiguration
 */
suspend fun AsymmetricEncryptionAlgorithm.RSA.decryptorFor(
    privateKey: RsaPrivateKey,
    configure: ConfigurePlatformDecryptor = null
) = decryptorForImpl(privateKey, configure)
