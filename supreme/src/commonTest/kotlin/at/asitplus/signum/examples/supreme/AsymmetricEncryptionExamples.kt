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
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe

val AsymmetricEncryptionExamples by testSuite {
    test("supreme-rsa-enc") {
        val rsaSigner = Signer.Ephemeral { rsa { bits = 2048 } }
        val publicKey = rsaSigner.publicKey as RsaPublicKey
        val privateKey = rsaSigner.exportPrivateKey() as RsaPrivateKey
        val message = "Short secret".encodeToByteArray()
        // --8<-- [start:supreme-rsa-enc]
        /* (1)! */ val algorithm = AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA256

        /* (2)! */ val encrypted = algorithm.encryptorFor(publicKey).encrypt(message)

        /* (3)! */ val decrypted = algorithm.decryptorFor(privateKey).decrypt(encrypted)
        /* (4)! */ decrypted shouldBe message
        // --8<-- [end:supreme-rsa-enc]
        encrypted shouldNotBe message
        // OAEP is randomized
        algorithm.encryptorFor(publicKey).encrypt(message) shouldNotBe encrypted
        shouldThrowAny {
            AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA512.decryptorFor(privateKey).decrypt(encrypted)
        }
    }
}
