package at.asitplus.signum.indispensable.agree

import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.InMemoryKeysProvider
import at.asitplus.signum.indispensable.sign.requireCapabilities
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
            // The request carries the ECDH intent, so that providers without key agreement decline before importing
            // the key. A signer without key agreement support for this request is terminal.
            val config = DSL.resolve(::InMemorySignerConfiguration) { keyAgreement = true }
            ServiceLoader.load<InMemoryKeysProvider>().getSuspending(this) {
                createSignerForKey(EcdsaAlgorithm.withSHA256, it, config)?.requireCapabilities(config, this)
            }.let { it as UsableECDHPrivateValue }.keyAgreement(peer)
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
