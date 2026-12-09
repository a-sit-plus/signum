@file:OptIn(SecretExposure::class, HazardousMaterials::class)

package at.asitplus.signum.examples.supreme

import at.asitplus.signum.HazardousMaterials
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.asymmetric.AsymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.sign.RsaPrivateKey
import at.asitplus.signum.indispensable.sign.RsaPublicKey
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.supreme.asymmetric.decryptorFor
import at.asitplus.signum.supreme.asymmetric.encryptorFor
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe

private val shortSecret = "Short secret".encodeToByteArray()

/** A fresh RSA-2048 key pair. */
private suspend fun rsaKeyPair(): Pair<RsaPublicKey, RsaPrivateKey> {
    val rsaSigner = Signer.Ephemeral { rsa { bits = 2048 } }
    return rsaSigner.publicKey as RsaPublicKey to rsaSigner.exportPrivateKey() as RsaPrivateKey
}

val AsymmetricEncryptionExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    "RSA-OAEP with SHA-256" - {
        "decrypts what it encrypted" {
            val (publicKey, privateKey) = rsaKeyPair()
            val message = shortSecret
            // --8<-- [start:supreme-rsa-enc]
        /* (1)! */ val algorithm = AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA256

        /* (2)! */ val encrypted = algorithm.encryptorFor(publicKey).encrypt(message)

        /* (3)! */ val decrypted = algorithm.decryptorFor(privateKey).decrypt(encrypted)
        /* (4)! */ decrypted shouldBe message
            // --8<-- [end:supreme-rsa-enc]
        }
        "produces a ciphertext that differs from the message" {
            val (publicKey, _) = rsaKeyPair()
            AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA256.encryptorFor(publicKey).encrypt(shortSecret) shouldNotBe
                shortSecret
        }
        "is randomized, so encrypting twice yields different ciphertexts" {
            val (publicKey, _) = rsaKeyPair()
            val encryptor = AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA256.encryptorFor(publicKey)
            encryptor.encrypt(shortSecret) shouldNotBe encryptor.encrypt(shortSecret)
        }
        "ciphertexts do not decrypt with RSA-OAEP with SHA-512" {
            val (publicKey, privateKey) = rsaKeyPair()
            val encrypted = AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA256.encryptorFor(publicKey).encrypt(shortSecret)
            shouldThrowAny {
                AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA512.decryptorFor(privateKey).decrypt(encrypted)
            }
        }
    }
}
