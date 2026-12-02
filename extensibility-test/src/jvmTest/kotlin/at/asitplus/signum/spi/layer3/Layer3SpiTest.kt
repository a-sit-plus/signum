package at.asitplus.signum.spi.layer3

import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe

private const val OVERRIDE = "0707070707070707070707070707070707070707070707070707070707070707"

/** Registry contract checks that need a pristine JVM per scenario. */
val Layer3SpiTest by testSuite {

    test("P4 a module installed after an override puts its providers ahead of it: install modules first") {
        val (code, line) = runInFreshJvm(Layer3Scenarios::class.java, "P4-before")
        code shouldBe 0
        line shouldBe "sha256(abc)=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    }

    test("P4 an override registered after installSupreme() takes precedence, and a second install does not undo it") {
        val (code, line) = runInFreshJvm(Layer3Scenarios::class.java, "P4-after")
        code shouldBe 0
        line shouldBe "sha256(abc)=$OVERRIDE"
    }

    test("P6 without any digest provider, digesting is exhaustion: UnsupportedCryptoException") {
        val (code, line) = runInFreshJvm(Layer3Scenarios::class.java, "P6")
        code shouldBe 0
        line shouldBe "sha256(abc)=UnsupportedCryptoException"
    }

    test("C5 JVM interruption from a provider propagates unchanged") {
        val (code, line) = runInFreshJvm(Layer3Scenarios::class.java, "C5")
        code shouldBe 0
        line shouldBe "thrown=java.lang.InterruptedException"
    }
}
