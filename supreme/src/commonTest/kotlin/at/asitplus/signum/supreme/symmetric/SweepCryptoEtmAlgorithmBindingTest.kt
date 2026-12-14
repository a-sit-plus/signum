// Target: module `supreme`, source set `commonTest`
// Path:   supreme/src/commonTest/kotlin/at/asitplus/signum/supreme/symmetric/SweepCryptoEtmAlgorithmBindingTest.kt
//
// Finding: the encrypt-then-MAC decrypt overload (`decryptAuthenticatedIntegrated` in supreme/.../symmetric/decrypt.kt)
// never checks that the sealed box's algorithm is the key's algorithm, unlike every other decrypt overload. The MAC
// check then uses the *box's* tag length and MAC input calculation. A box built with a 1-byte-tag `Custom` variant is
// accepted under a key generated for full-tag AES-CBC-HMAC, so a forgery needs at most 256 tries.
//
// Expected to FAIL on the current code:
//  * "rejects a sealed box whose algorithm differs from the key's" -> no IllegalArgumentException is thrown,
//    decryption returns the plaintext.
//  * "a 1-byte-tag box with a tampered IV is never accepted" -> `accepted shouldBe 0` fails with "expected:<0> but
//    was:<1>" (exactly one of the 256 guessed tags decrypts to the attacker-modified plaintext).
@file:OptIn(HazardousMaterials::class)

package at.asitplus.signum.supreme.symmetric

import at.asitplus.signum.HazardousMaterials
import at.asitplus.signum.indispensable.misc.bytes
import at.asitplus.signum.indispensable.symmetric.*
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

val SweepCryptoEtmAlgorithmBindingTest by matrixSuite {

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
