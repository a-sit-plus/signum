package at.asitplus.signum.examples.supreme

import at.asitplus.signum.supreme.asymmetric.HPKE
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe

val HpkeExamples by testSuite {
    test("supreme-hpke-base") {
        val message = "Hello, recipient!".encodeToByteArray()
        val aad = "associated data".encodeToByteArray()
        val info = "application context".encodeToByteArray()
        // --8<-- [start:supreme-hpke-base]
        val hpke = HPKE(HPKE.KEM.DHKEM_P256_HKDF_SHA256, HPKE.KDF.HKDF_SHA256, HPKE.AEAD.AES_128_GCM)

        // recipient: generate a key pair and publish the public key
        val recipient = hpke.kem.GenerateKeyPair()

        // sender: set up a context for the recipient's public key and seal a message
        val (encapsulatedKey, senderContext) = hpke.SetupBaseS(recipient.pk, info)
        val ciphertext = senderContext.Seal(aad, message)

        // recipient: set up the matching context from the encapsulated key and open the message
        val recipientContext = hpke.SetupBaseR(encapsulatedKey, recipient.sk, info)
        val decrypted = recipientContext.Open(aad, ciphertext)
        // --8<-- [end:supreme-hpke-base]
        decrypted shouldBe message
        val otherContext = hpke.SetupBaseR(encapsulatedKey, recipient.sk, info)
        shouldThrowAny { otherContext.Open("other aad".encodeToByteArray(), ciphertext) }
    }
}
