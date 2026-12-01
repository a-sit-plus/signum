package at.asitplus.signum.examples.supreme

import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.agree.KeyAgreementPrivateValue
import at.asitplus.signum.indispensable.agree.keyAgreement
import at.asitplus.signum.supreme.agree.Ephemeral
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe

val KeyAgreementExamples by testSuite {
    test("supreme-ecdh-ephemeral") {
        // --8<-- [start:supreme-ecdh-ephemeral]
        /* (1)! */ val alice = KeyAgreementPrivateValue.ECDH.Ephemeral(ECCurve.SECP_256_R_1)
        val bob = KeyAgreementPrivateValue.ECDH.Ephemeral(ECCurve.SECP_256_R_1)

        /* (2)! */ val secretAtAlice = alice.keyAgreement(bob.publicValue)
        /* (3)! */ val secretAtBob = bob.keyAgreement(alice.publicValue)
        /* (4)! */ secretAtAlice shouldBe secretAtBob
        // --8<-- [end:supreme-ecdh-ephemeral]
        val mallory = KeyAgreementPrivateValue.ECDH.Ephemeral(ECCurve.SECP_256_R_1)
        mallory.keyAgreement(alice.publicValue) shouldNotBe secretAtAlice
    }
}
