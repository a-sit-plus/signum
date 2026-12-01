package at.asitplus.signum.examples.migration

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.supreme.installSupreme
import io.kotest.matchers.shouldBe
import de.infix.testBalloon.framework.core.testSuite

val MigrationJvmExamples by testSuite {
    test("migration-kmmresult") {
        Signum.installSupreme()
        val signer = Signer.Ephemeral { ec { } }
        val key = signer.publicKey
        val algorithm = signer.signatureAlgorithm
        val data = "verify this".encodeToByteArray()
        val signature = signer.sign(data).signature

        // --8<-- [start:migration-kmmresult]
        /* (1)! */ val jcaKey = key.toJcaPublicKey()
        /* (2)! */ val verifier = algorithm.verifierFor(key)
        // --8<-- [end:migration-kmmresult]

        jcaKey.algorithm shouldBe "EC"
        verifier.verify(data, signature) shouldBe SignatureVerifier.Success
    }
}
