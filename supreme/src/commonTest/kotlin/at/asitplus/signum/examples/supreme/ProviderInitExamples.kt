package at.asitplus.signum.examples.supreme

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

/** Signs with a fresh P-384 key and verifies the signature. */
private suspend fun signsAndVerifies() {
    val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
    val data = byteArrayOf(1, 2, 3)
    signer.makeVerifier().verify(data, signer.sign(data).signature) shouldBe SignatureVerifier.Success
}

val ProviderInitExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    "Installing Supreme" - {
        "makes Supreme's operations available" {
            // --8<-- [start:supreme-init]
        /* (1)! */ Signum.installSupreme()
            // --8<-- [end:supreme-init]
            signsAndVerifies()
        }
        "is idempotent" {
            Signum.installSupreme()
            Signum.installSupreme()
            signsAndVerifies()
        }
    }
}
