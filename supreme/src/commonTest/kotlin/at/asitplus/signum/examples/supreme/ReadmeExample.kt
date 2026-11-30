package at.asitplus.signum.examples.supreme

import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verify
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

val ReadmeExample by testSuite {
    test("ephemeral signer: sign and verify") {
        // --8<-- [start:readme-slice]
        val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }
        val data = "Hello, Signum!".encodeToByteArray()

        val signature = signer.sign(data).signature

        val verifier = signer.makeVerifier()
        val result = verifier.verify(data, signature) // throws InvalidSignature if it does not match
        // --8<-- [end:readme-slice]
        result shouldBe SignatureVerifier.Success
        shouldThrow<InvalidSignature> { verifier.verify("Hello, Mallory!".encodeToByteArray(), signature) }
    }
}
