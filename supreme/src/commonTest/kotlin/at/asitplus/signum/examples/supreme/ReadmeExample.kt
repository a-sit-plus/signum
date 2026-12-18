package at.asitplus.signum.examples.supreme

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

val ReadmeExample by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    "A signature by an ephemeral P-384 signer" - {
        "verifies over the signed data" {
            // --8<-- [start:readme-slice]
        /* (1)! */ Signum.installSupreme()

        /* (2)! */ val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
        /* (3)! */ val data = "Hello, Signum!".encodeToByteArray()

        /* (4)! */ val signature = signer.sign(data).signature

        /* (5)! */ val verifier = signer.makeVerifier()
        /* (6)! */ val result = verifier.verify(data, signature) // throws InvalidSignature if it does not match
            // --8<-- [end:readme-slice]
            result shouldBe SignatureVerifier.Success
        }
        "fails verification over other data" {
            val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
            val signature = signer.sign("Hello, Signum!".encodeToByteArray()).signature
            shouldThrow<InvalidSignature> {
                signer.makeVerifier().verify("Hello, Mallory!".encodeToByteArray(), signature)
            }
        }
    }
}
