package at.asitplus.signum.examples.supreme

import at.asitplus.signum.supreme.asymmetric.HPKE
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe

private val hpkeMessage = "Hello, recipient!".encodeToByteArray()
private val hpkeAad = "associated data".encodeToByteArray()
private val hpkeInfo = "application context".encodeToByteArray()

/** Seals [hpkeMessage] to a fresh recipient key; returns a fresh recipient context and the ciphertext. */
private suspend fun sealedToRecipient(): Pair<HPKE.Context.R, ByteArray> {
    val hpke = HPKE(HPKE.KEM.DHKEM_P384_HKDF_SHA384, HPKE.KDF.HKDF_SHA384, HPKE.AEAD.AES_256_GCM)
    val recipient = hpke.kem.GenerateKeyPair()
    val (encapsulatedKey, senderContext) = hpke.SetupBaseS(recipient.pk, hpkeInfo)
    val ciphertext = senderContext.Seal(hpkeAad, hpkeMessage)
    return hpke.SetupBaseR(encapsulatedKey, recipient.sk, hpkeInfo) to ciphertext
}

val HpkeExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    "An HPKE base-mode message (DHKEM P-384, HKDF-SHA384, AES-256-GCM)" - {
        "opens with the recipient's private key" {
            val message = hpkeMessage
            val aad = hpkeAad
            val info = hpkeInfo
            // --8<-- [start:supreme-hpke-base]
        /* (1)! */ val hpke = HPKE(HPKE.KEM.DHKEM_P384_HKDF_SHA384, HPKE.KDF.HKDF_SHA384, HPKE.AEAD.AES_256_GCM)

        /* (2)! */ val recipient = hpke.kem.GenerateKeyPair()

        /* (3)! */ val (encapsulatedKey, senderContext) = hpke.SetupBaseS(recipient.pk, info)
        /* (4)! */ val ciphertext = senderContext.Seal(aad, message)

        /* (5)! */ val recipientContext = hpke.SetupBaseR(encapsulatedKey, recipient.sk, info)
        /* (6)! */ val decrypted = recipientContext.Open(aad, ciphertext)
        /* (7)! */ decrypted shouldBe message
            // --8<-- [end:supreme-hpke-base]
        }
        "does not open with other associated data" {
            val (recipientContext, ciphertext) = sealedToRecipient()
            shouldThrowAny { recipientContext.Open("other aad".encodeToByteArray(), ciphertext) }
        }
    }
}
