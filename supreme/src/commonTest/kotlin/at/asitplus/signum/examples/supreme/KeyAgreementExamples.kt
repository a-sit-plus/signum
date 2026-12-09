package at.asitplus.signum.examples.supreme

import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.agree.KeyAgreementPrivateValue
import at.asitplus.signum.indispensable.agree.keyAgreement
import at.asitplus.signum.supreme.agree.Ephemeral
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe

val KeyAgreementExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    "ECDH on P-384" - {
        "yields the same secret on both sides" {
            // --8<-- [start:supreme-ecdh-ephemeral]
        /* (1)! */ val alice = KeyAgreementPrivateValue.ECDH.Ephemeral(ECCurve.SECP_384_R_1)
            val bob = KeyAgreementPrivateValue.ECDH.Ephemeral(ECCurve.SECP_384_R_1)

        /* (2)! */ val secretAtAlice = alice.keyAgreement(bob.publicValue)
        /* (3)! */ val secretAtBob = bob.keyAgreement(alice.publicValue)
        /* (4)! */ secretAtAlice shouldBe secretAtBob
            // --8<-- [end:supreme-ecdh-ephemeral]
        }
        "yields another secret with a third party's key" {
            val alice = KeyAgreementPrivateValue.ECDH.Ephemeral(ECCurve.SECP_384_R_1)
            val bob = KeyAgreementPrivateValue.ECDH.Ephemeral(ECCurve.SECP_384_R_1)
            val mallory = KeyAgreementPrivateValue.ECDH.Ephemeral(ECCurve.SECP_384_R_1)
            mallory.keyAgreement(alice.publicValue) shouldNotBe alice.keyAgreement(bob.publicValue)
        }
    }
}
