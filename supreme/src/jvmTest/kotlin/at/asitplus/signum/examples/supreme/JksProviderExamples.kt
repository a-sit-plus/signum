package at.asitplus.signum.examples.supreme

import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.os.JKSProvider
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe
import java.nio.file.Files
import kotlin.time.Duration.Companion.days

val JksProviderExamples by testSuite {
    test("supreme-init-jks") {
        val keystorePath = Files.createTempFile("signum-docs", ".p12").also { Files.delete(it) }
        try {
            // --8<-- [start:supreme-init-jks]
        /* (1)! */ val fileBacked = JKSProvider {
            /* (2)! */ file {
                /* (3)! */ file = keystorePath
                /* (4)! */ password = "keystore password".toCharArray()
                }
            }

        /* (5)! */ val inMemory = JKSProvider.Ephemeral()
            // --8<-- [end:supreme-init-jks]
            val key = fileBacked.createSigningKey("persisted")
            Files.exists(keystorePath) shouldBe true
            inMemory.createSigningKey("ephemeral").alias shouldBe "ephemeral"
            shouldThrow<NoSuchElementException> { inMemory.getSignerForKey("persisted") }
            key.alias shouldBe "persisted"
        } finally {
            Files.deleteIfExists(keystorePath)
        }
    }

    test("supreme-keygen-jvm, supreme-keyload-jvm, supreme-keydelete-jvm") {
        val provider = JKSProvider.Ephemeral()
        // --8<-- [start:supreme-keygen-jvm]
    /* (1)! */ val ecSigner = provider.createSigningKey("my-ec-key") {
        /* (2)! */ ec {
                curve = ECCurve.SECP_384_R_1
            /* (3)! */ digests = setOf(Digest.SHA384)
            }
        /* (4)! */ privateKeyPassword = "key password".toCharArray()
        /* (5)! */ certificateValidityPeriod = 90.days
        }

        val rsaSigner = provider.createSigningKey("my-rsa-key") {
        /* (6)! */ rsa {
                bits = 2048
                digests = setOf(Digest.SHA256)
                paddings = setOf(RsaAlgorithm.Padding.PSS)
            }
        }
        // --8<-- [end:supreme-keygen-jvm]
        ecSigner.signatureAlgorithm shouldBe EcdsaAlgorithm(Digest.SHA384, ECCurve.SECP_384_R_1)
        rsaSigner.signatureAlgorithm shouldBe RsaAlgorithm(RsaAlgorithm.Padding.PSS, Digest.SHA256)

        // --8<-- [start:supreme-keyload-jvm]
    /* (1)! */ val loaded = provider.getSignerForKey("my-ec-key") {
        /* (2)! */ privateKeyPassword = "key password".toCharArray()
        }
        // --8<-- [end:supreme-keyload-jvm]
        loaded.publicKey shouldBe ecSigner.publicKey
        loaded.signatureAlgorithm shouldBe EcdsaAlgorithm(Digest.SHA384, ECCurve.SECP_384_R_1)
        shouldThrowAny { provider.getSignerForKey("my-ec-key") { privateKeyPassword = "wrong".toCharArray() } }
        val data = "persisted key".encodeToByteArray()
        loaded.makeVerifier().verify(data, loaded.sign(data).signature) shouldBe SignatureVerifier.Success

        // --8<-- [start:supreme-keydelete-jvm]
    /* (1)! */ provider.deleteSigningKey("my-ec-key")
        // --8<-- [end:supreme-keydelete-jvm]
        shouldThrow<NoSuchElementException> { provider.getSignerForKey("my-ec-key") }
        provider.getSignerForKey("my-rsa-key").publicKey shouldBe rsaSigner.publicKey
    }
}
