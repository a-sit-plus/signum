@file:OptIn(HazardousMaterials::class, SecretExposure::class)

package at.asitplus.signum.examples.supreme

import at.asitplus.awesn1.encoding.encodeTo4Bytes
import at.asitplus.signum.HazardousMaterials
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.indispensable.misc.bytes
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.symmetric.authTag
import at.asitplus.signum.indispensable.symmetric.encryptionKey
import at.asitplus.signum.indispensable.symmetric.from
import at.asitplus.signum.indispensable.symmetric.keyFrom
import at.asitplus.signum.indispensable.symmetric.macKey
import at.asitplus.signum.indispensable.symmetric.nonce
import at.asitplus.signum.indispensable.symmetric.randomKey
import at.asitplus.signum.indispensable.symmetric.sealedBox
import at.asitplus.signum.indispensable.symmetric.secretKey
import at.asitplus.signum.supreme.symmetric.decrypt
import at.asitplus.signum.supreme.symmetric.encrypt
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe

val SymmetricExamples by testSuite {
    val secret = "Top secret".encodeToByteArray()
    val context = "Bound to this context".encodeToByteArray()

    test("supreme-sym-gcm") {
        // --8<-- [start:supreme-sym-gcm]
        /* (1)! */ val key = SymmetricEncryptionAlgorithm.AES_256.GCM.randomKey()
        /* (2)! */ val sealedBox = key.encrypt(secret, authenticatedData = context)

        /* (3)! */ val decrypted = sealedBox.decrypt(key, authenticatedData = context)
        /* (4)! */ decrypted shouldBe secret
        // --8<-- [end:supreme-sym-gcm]
        shouldThrowAny { sealedBox.decrypt(key, authenticatedData = "Other context".encodeToByteArray()) }
        shouldThrowAny { sealedBox.decrypt(SymmetricEncryptionAlgorithm.AES_256.GCM.randomKey(), context) }
    }

    test("supreme-sym-chacha") {
        // --8<-- [start:supreme-sym-chacha]
        val key = SymmetricEncryptionAlgorithm.ChaCha20Poly1305.randomKey()
        val sealedBox = key.encrypt(secret, authenticatedData = context)

        val decrypted = sealedBox.decrypt(key, authenticatedData = context)
        // --8<-- [end:supreme-sym-chacha]
        decrypted shouldBe secret
        sealedBox.nonce.size shouldBe 12
        sealedBox.authTag.size shouldBe 16
    }

    test("supreme-sym-cbc-hmac") {
        // --8<-- [start:supreme-sym-cbc-hmac]
        val key = SymmetricEncryptionAlgorithm.AES_256.CBC.HMAC.SHA_512.randomKey()
        val sealedBox = key.encrypt(secret, authenticatedData = context)

        val decrypted = sealedBox.decrypt(key, authenticatedData = context)
        // --8<-- [end:supreme-sym-cbc-hmac]
        decrypted shouldBe secret
        shouldThrowAny { sealedBox.decrypt(key, authenticatedData = "Other context".encodeToByteArray()) }
    }

    test("supreme-sym-custom-cbc-hmac") {
        // --8<-- [start:supreme-sym-custom-cbc-hmac]
        val algorithm = SymmetricEncryptionAlgorithm.AES_192.CBC.HMAC.SHA_512
            // a custom HMAC input calculation: a shorter version of RFC 7518
            .Custom(32.bytes) { ciphertext, iv, aad -> aad + iv + ciphertext + aad.size.encodeTo4Bytes() }

        // any MAC key size is fine; omitting it generates a MAC key as long as the encryption key
        val key = algorithm.randomKey(macKeyLength = 32.bit)
        val sealedBox = key.encrypt(secret, authenticatedData = context)

        val decrypted = sealedBox.decrypt(key, authenticatedData = context)
        // --8<-- [end:supreme-sym-custom-cbc-hmac]
        decrypted shouldBe secret
        shouldThrowAny { sealedBox.decrypt(key, authenticatedData = "Other context".encodeToByteArray()) }
    }

    test("supreme-sym-import-export") {
        val original = SymmetricEncryptionAlgorithm.AES_256.GCM.randomKey()
        val sealedBox = original.encrypt(secret)
        // --8<-- [start:supreme-sym-import-export]
        val exported: ByteArray = original.secretKey // handle with care!

        val imported = SymmetricEncryptionAlgorithm.AES_256.GCM.keyFrom(exported)
        // --8<-- [end:supreme-sym-import-export]
        imported shouldBe original
        sealedBox.decrypt(imported) shouldBe secret

        // keys with a dedicated MAC key export both parts
        run {
            val algorithm = SymmetricEncryptionAlgorithm.AES_128.CBC.HMAC.SHA_256
            val macKey = algorithm.randomKey()
            algorithm.keyFrom(macKey.encryptionKey, macKey.macKey) shouldBe macKey
        }
    }

    test("supreme-sym-sealedbox-reconstruct") {
        val algorithm = SymmetricEncryptionAlgorithm.ChaCha20Poly1305
        val key = algorithm.randomKey()
        val original = key.encrypt(secret, authenticatedData = context)
        // received from elsewhere, for example as three separate fields
        val nonce = original.nonce
        val ciphertext = original.encryptedData
        val authTag = original.authTag
        // --8<-- [start:supreme-sym-sealedbox-reconstruct]
        val sealedBox = algorithm.sealedBox.withNonce(nonce).from(ciphertext, authTag)

        val decrypted = sealedBox.decrypt(key, authenticatedData = context)
        // --8<-- [end:supreme-sym-sealedbox-reconstruct]
        decrypted shouldBe secret
        sealedBox shouldBe original
    }
}
