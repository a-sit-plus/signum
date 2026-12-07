package at.asitplus.signum.examples.ext

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.ECCurveProvider
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.supreme.installSupreme
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

// --8<-- [start:ext-curve-provider]
/* (1)! */ object DemoCurve : ECCurve {
        override val name = "DEMO_CURVE"
        override val oid = ObjectIdentifier("1.3.6.1.4.1.55555.11.1")
        override val order = ECCurve.SECP_384_R_1.order
        override val cofactor = 1
    }

    object DemoCurveProvider : ECCurveProvider {
    /* (2)! */ override val curves get() = listOf(DemoCurve)
    }
// --8<-- [end:ext-curve-provider]

val CurveProviderExamples by testSuite {
    test("ext-curve-provider: a custom curve shows up in ECCurve.entries") {
        Signum.installSupreme()
        // --8<-- [start:ext-curve-register]
        ServiceLoader.register<ECCurveProvider>(DemoCurveProvider)
        // --8<-- [end:ext-curve-register]
        ECCurve.entries.contains(DemoCurve) shouldBe true
        ECCurve.withOid(DemoCurve.oid) shouldBe DemoCurve
        ECCurve.valueOf("DEMO_CURVE") shouldBe DemoCurve
        // built-in curves are untouched
        ECCurve.entries.containsAll(listOf(ECCurve.SECP_256_R_1, ECCurve.SECP_384_R_1, ECCurve.SECP_521_R_1)) shouldBe true
        // a curve description alone does not bring operations: Supreme cannot generate keys on it
        shouldThrow<UnsupportedCryptoException> { Signer.Ephemeral { ec { curve = DemoCurve } } }
    }
}
