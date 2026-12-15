@file:OptIn(HazardousMaterials::class)

package at.asitplus.signum.supreme.symmetric

import at.asitplus.signum.HazardousMaterials
import at.asitplus.signum.indispensable.misc.bytes
import at.asitplus.signum.indispensable.symmetric.*
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

/** Encrypt-then-MAC decryption takes tag length and MAC from the key's algorithm, never from a box of another one. */
val EtmAlgorithmBindingTest by matrixSuite {

    "Encrypt-then-MAC decryption binds the sealed box to the key's algorithm" - {
        val keyAlgorithm = SymmetricEncryptionAlgorithm.AES_256.CBC.HMAC.SHA_256
        val oneByteTag = keyAlgorithm.Custom(1.bytes, DefaultMacInputCalculation)
        val plaintext = "Transfer 10 EUR to Alice".encodeToByteArray()
        val aad = "header".encodeToByteArray()

        "rejects a sealed box whose algorithm differs from the key's" {
            val key = keyAlgorithm.randomKey()
            val honest = key.encrypt(plaintext, aad)
            val truncated = oneByteTag.sealedBox.withNonce(honest.nonce)
                .from(honest.encryptedData, honest.authTag.copyOf(1))
            shouldThrow<IllegalArgumentException> { truncated.decrypt(key, aad) }
        }

        "a 1-byte-tag box with a tampered IV is never accepted" {
            val key = keyAlgorithm.randomKey()
            val honest = key.encrypt(plaintext, aad)
            // Flipping an IV bit flips the same bit of the first plaintext block and leaves the CBC padding intact.
            val tamperedIv = honest.nonce.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
            var accepted = 0
            for (guess in 0..255) {
                val forged = oneByteTag.sealedBox.withNonce(tamperedIv)
                    .from(honest.encryptedData, byteArrayOf(guess.toByte()))
                try {
                    val _ = forged.decrypt(key, aad)
                    accepted++
                } catch (_: Exception) {
                }
            }
            accepted shouldBe 0
        }
    }
}
