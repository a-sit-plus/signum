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
        /* (1)! */ val hpke = HPKE(HPKE.KEM.DHKEM_P256_HKDF_SHA256, HPKE.KDF.HKDF_SHA256, HPKE.AEAD.AES_128_GCM)

        /* (2)! */ val recipient = hpke.kem.GenerateKeyPair()

        /* (3)! */ val (encapsulatedKey, senderContext) = hpke.SetupBaseS(recipient.pk, info)
        /* (4)! */ val ciphertext = senderContext.Seal(aad, message)

        /* (5)! */ val recipientContext = hpke.SetupBaseR(encapsulatedKey, recipient.sk, info)
        /* (6)! */ val decrypted = recipientContext.Open(aad, ciphertext)
        /* (7)! */ decrypted shouldBe message
        // --8<-- [end:supreme-hpke-base]
        val otherContext = hpke.SetupBaseR(encapsulatedKey, recipient.sk, info)
        shouldThrowAny { otherContext.Open("other aad".encodeToByteArray(), ciphertext) }
    }
}
