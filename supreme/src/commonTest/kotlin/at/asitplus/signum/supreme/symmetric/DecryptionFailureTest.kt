package at.asitplus.signum.supreme.symmetric

import at.asitplus.signum.indispensable.symmetric.*
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow

/** On iOS, CryptoKit reports these failures as an `NSError`, which must not surface as a bare [Throwable]. */
val DecryptionFailureTest by matrixSuite {

    val plaintext = "Transfer 10 EUR to Alice".encodeToByteArray()
    val algorithms = listOf(
        SymmetricEncryptionAlgorithm.AES_128.GCM,
        SymmetricEncryptionAlgorithm.AES_192.GCM,
        SymmetricEncryptionAlgorithm.AES_256.GCM,
        SymmetricEncryptionAlgorithm.ChaCha20Poly1305,
    )

    "catch (e: Exception) covers decryption" - {
        "with the wrong key" - {
            algorithms.asData(nameFn = { it.name }) test { algorithm ->
                val box = algorithm.randomKey().encrypt(plaintext)
                val _ = shouldThrow<Exception> { box.decrypt(algorithm.randomKey()) }
            }
        }

        "of a tampered ciphertext" - {
            algorithms.asData(nameFn = { it.name }) test { algorithm ->
                val key = algorithm.randomKey()
                val box = key.encrypt(plaintext)
                val tampered = box.encryptedData.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
                val _ = shouldThrow<Exception> {
                    algorithm.sealedBox.withNonce(box.nonce).from(tampered, box.authTag).decrypt(key)
                }
            }
        }
    }
}
