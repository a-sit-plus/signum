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
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe

val ProviderInitExamples by testSuite {
    test("supreme-init") {
        // --8<-- [start:supreme-init]
    /* (1)! */ Signum.installSupreme()
        // --8<-- [end:supreme-init]
        // installation is idempotent and Supreme's operations are available afterwards
        Signum.installSupreme()
        val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
        val data = byteArrayOf(1, 2, 3)
        signer.makeVerifier().verify(data, signer.sign(data).signature) shouldBe SignatureVerifier.Success
    }
}
