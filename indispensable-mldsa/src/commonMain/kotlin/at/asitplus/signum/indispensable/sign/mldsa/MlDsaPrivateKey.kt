package at.asitplus.signum.indispensable.sign.mldsa

import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.SourceRepresentationStorage

/**
 * Derives the public key of an [MlDsaPrivateKey] that was decoded without one.
 *
 * Deriving an ML-DSA public key runs ML-DSA key generation (FIPS 204 Algorithm 6), which needs an ML-DSA
 * implementation. _Indispensable ML-DSA_ has none, so [MlDsaPrivateKey.WithoutPublicKey.withPublicKey] asks the
 * registered providers. _Supreme ML-DSA_ registers one on the JVM, Android and iOS (there for keys with a seed).
 */
interface MlDsaPublicKeyDerivationProvider {
    /** Returns the public key of [privateKey], or `null` if this provider cannot derive it. */
    fun derivePublicKey(privateKey: MlDsaPrivateKey): MlDsaPublicKey?
}

/**
 * An ML-DSA private key in one of the three forms of RFC 9881 Section 6: the 32-byte [seed], the
 * FIPS 204 [expandedKey], or both. At least one of them is present.
 *
 * Values compare by parameter set, seed and expanded key; the public key is not compared, because the private
 * key determines it. A key holding only a seed and the same key holding seed and expanded key are not equal,
 * since telling them apart would require running ML-DSA key generation.
 *
 * [toString] never renders key material.
 */
sealed class MlDsaPrivateKey private constructor(
    val parameterSet: MlDsaParameterSet,
    seed: ByteArray?,
    expandedKey: ByteArray?,
) : PrivateKey {

    protected val seedBytes = seed?.copyOf()
    protected val expandedKeyBytes = expandedKey?.copyOf()

    init {
        require(seedBytes != null || expandedKeyBytes != null) { "An ML-DSA private key needs a seed, an expanded key, or both" }
        if (seedBytes != null) require(seedBytes.size == SEED_SIZE) { "ML-DSA seed must be $SEED_SIZE bytes" }
        if (expandedKeyBytes != null) require(parameterSet.expandedPrivateKeyLength.matchesBytes(expandedKeyBytes.size)) {
            "${parameterSet.jcaName} expanded private key must be ${parameterSet.expandedPrivateKeyLength.bytes} bytes"
        }
    }

    /** A copy of the 32-byte seed ξ (FIPS 204 Algorithm 1), or `null` if this key holds only the expanded key. */
    @SecretExposure
    val seed: ByteArray? get() = seedBytes?.copyOf()

    /** A copy of the FIPS 204 private key encoding, or `null` if this key holds only the seed. */
    @SecretExposure
    val expandedKey: ByteArray? get() = expandedKeyBytes?.copyOf()

    override val sourceRepresentation = SourceRepresentationStorage()

    override fun equals(other: Any?): Boolean =
        (this === other) || ((other is MlDsaPrivateKey) && (parameterSet == other.parameterSet) &&
                seedBytes.contentEquals(other.seedBytes) && expandedKeyBytes.contentEquals(other.expandedKeyBytes))

    override fun hashCode(): Int =
        31 * (31 * parameterSet.hashCode() + seedBytes.contentHashCode()) + expandedKeyBytes.contentHashCode()

    protected val form: String
        get() = when {
            seedBytes != null && expandedKeyBytes != null -> "seed and expanded key"
            seedBytes != null -> "seed"
            else -> "expanded key"
        }

    /**
     * An ML-DSA private key together with its public key. This is the form signers accept.
     *
     * The constructor checks only that the parameter sets match: whether [publicKey] belongs to the private key can
     * only be checked by an ML-DSA implementation. _Supreme ML-DSA_'s signers check it when they import the key.
     */
    class WithPublicKey(
        parameterSet: MlDsaParameterSet,
        seed: ByteArray?,
        expandedKey: ByteArray?,
        override val publicKey: MlDsaPublicKey,
    ) : MlDsaPrivateKey(parameterSet, seed, expandedKey), PrivateKey.WithPublicKey {
        init {
            require(publicKey.parameterSet == parameterSet) {
                "${parameterSet.jcaName} private key cannot carry a ${publicKey.parameterSet.jcaName} public key"
            }
        }

        override fun toString() = "MlDsaPrivateKey.WithPublicKey(${parameterSet.jcaName}, $form)"
    }

    /** An ML-DSA private key without its public key, as decoded from PKCS#8. */
    class WithoutPublicKey(
        parameterSet: MlDsaParameterSet,
        seed: ByteArray?,
        expandedKey: ByteArray?,
    ) : MlDsaPrivateKey(parameterSet, seed, expandedKey) {

        /** Attaches a known [publicKey]. See [WithPublicKey] for what is checked. */
        fun withPublicKey(publicKey: MlDsaPublicKey): WithPublicKey =
            WithPublicKey(parameterSet, seedBytes, expandedKeyBytes, publicKey)

        /**
         * Derives the public key through the registered [MlDsaPublicKeyDerivationProvider]s.
         * Throws [at.asitplus.signum.UnsupportedCryptoException] if none can derive it.
         */
        fun withPublicKey(): WithPublicKey = withPublicKey(
            ServiceLoader.load<MlDsaPublicKeyDerivationProvider>().get(this) { key ->
                derivePublicKey(key)?.also {
                    require(it.parameterSet == key.parameterSet) { "Derived public key uses a different parameter set" }
                }
            }
        )

        override fun toString() = "MlDsaPrivateKey.WithoutPublicKey(${parameterSet.jcaName}, $form)"
    }

    companion object {
        /** Length of the seed ξ in bytes (FIPS 204). */
        const val SEED_SIZE = 32
    }
}
