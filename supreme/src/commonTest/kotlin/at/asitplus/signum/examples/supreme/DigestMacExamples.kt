@file:OptIn(ExperimentalStdlibApi::class)

package at.asitplus.signum.examples.supreme

import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.mac.mac
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe

val DigestMacExamples by testSuite {
    test("supreme-digest") {
        // --8<-- [start:supreme-digest]
        /* (1)! */ val digest = Digest.SHA256.digest("abc".encodeToByteArray())
        /* (2)! */ digest.toHexString() shouldBe "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        // --8<-- [end:supreme-digest]
    }

    test("supreme-hmac") {
        // --8<-- [start:supreme-hmac]
        /* (1)! */ val key = "Jefe".encodeToByteArray()
        /* (2)! */ val message = "what do ya want for nothing?".encodeToByteArray()

        /* (3)! */ val tag = HMAC.SHA256.mac(key, message)
        /* (4)! */ tag.toHexString() shouldBe "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        // --8<-- [end:supreme-hmac]
    }
}
