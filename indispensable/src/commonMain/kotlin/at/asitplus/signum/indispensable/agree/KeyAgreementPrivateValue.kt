package at.asitplus.signum.indispensable.agree

import at.asitplus.signum.indispensable.equalsCryptographically
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.InMemoryKeysProvider
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.dsl.DSL
import at.asitplus.signum.dsl.InMemorySignerConfiguration
import at.asitplus.signum.UnsupportedCryptoException
import kotlin.jvm.JvmName

/**
 * Key agreement private value. Always comes with the matching [publicValue].
 */
interface KeyAgreementPrivateValue {
    val publicValue: KeyAgreementPublicValue

    interface ECDH: KeyAgreementPrivateValue {
        override val publicValue: KeyAgreementPublicValue.ECDH
        companion object
    }
}

/**
 * This interface exists for technical reasons and brings nothing to the public API
 */
interface UsableECDHPrivateValue : KeyAgreementPrivateValue.ECDH {
    suspend fun keyAgreement(publicValue: KeyAgreementPublicValue.ECDH): ByteArray
}

/**
 * Performs key agreement
 */
suspend fun KeyAgreementPrivateValue.keyAgreement(publicValue: KeyAgreementPublicValue): ByteArray {
    return when (this) {
        is UsableECDHPrivateValue -> this.keyAgreement(publicValue.requireECDHPeer())
        is EcdsaPrivateKey.WithPublicKey -> {
            val peer = publicValue.requireECDHPeer()
            // Select on the agreement capability rather than on a concrete signer type, so that a provider returning
            // any signer that can perform ECDH for this key is usable.
            val config = DSL.resolve(::InMemorySignerConfiguration, null)
            ServiceLoader.load<InMemoryKeysProvider>().get(this) { key ->
                createSignerForKey(EcdsaAlgorithm.withSHA256, key, config)?.let { signer ->
                    // A provider's signer must hold this key; otherwise the next provider is tried.
                    check(signer.publicKey.equalsCryptographically(key.publicKey)) {
                        "The provider returned a signer for a different key"
                    }
                    signer as? UsableECDHPrivateValue
                }
            }.keyAgreement(peer)
        }

        else -> throw UnsupportedCryptoException("Key agreement is not supported for ${this::class.simpleName ?: "<unknown>"}")
    }
}

private fun KeyAgreementPublicValue.requireECDHPeer(): KeyAgreementPublicValue.ECDH =
    this as? KeyAgreementPublicValue.ECDH
        ?: throw IllegalArgumentException("Expected KeyAgreementPublicValue.ECDH, got ${this::class.simpleName}")

/** Performs ECDH key agreement of this key with [publicValue]. Throws [UnsupportedCryptoException] if the key does not support key agreement. */
@JvmName("keyAgreementEC")
suspend fun EcdsaPrivateKey.keyAgreement(publicValue: KeyAgreementPublicValue) =
    (this as? KeyAgreementPrivateValue.ECDH)?.keyAgreement(publicValue)
        ?: throw UnsupportedCryptoException("ECDSA private key does not support key agreement")
