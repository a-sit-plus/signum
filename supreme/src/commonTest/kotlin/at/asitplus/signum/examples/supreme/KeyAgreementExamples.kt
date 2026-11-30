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
        val alice = KeyAgreementPrivateValue.ECDH.Ephemeral(ECCurve.SECP_256_R_1)
        val bob = KeyAgreementPrivateValue.ECDH.Ephemeral(ECCurve.SECP_256_R_1)

        // both sides combine their private value with the other's public value
        val secretAtAlice = alice.keyAgreement(bob.publicValue)
        val secretAtBob = bob.keyAgreement(alice.publicValue)
        // --8<-- [end:supreme-ecdh-ephemeral]
        secretAtAlice shouldBe secretAtBob
        val mallory = KeyAgreementPrivateValue.ECDH.Ephemeral(ECCurve.SECP_256_R_1)
        mallory.keyAgreement(alice.publicValue) shouldNotBe secretAtAlice
    }
}
