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
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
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

val CurveProviderExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    // The first test registers the curve; the suite runs sequentially, so the tests after it see the registration.
    "A registered custom curve" - {
        "shows up in ECCurve.entries" {
            Signum.installSupreme()
            // --8<-- [start:ext-curve-register]
            ServiceLoader.register<ECCurveProvider>(DemoCurveProvider)
            // --8<-- [end:ext-curve-register]
            ECCurve.entries.contains(DemoCurve) shouldBe true
        }
        "is found by its OID" {
            ECCurve.withOid(DemoCurve.oid) shouldBe DemoCurve
        }
        "is found by its name" {
            ECCurve.valueOf("DEMO_CURVE") shouldBe DemoCurve
        }
        "leaves the built-in curves in place" {
            ECCurve.entries.containsAll(listOf(ECCurve.SECP_256_R_1, ECCurve.SECP_384_R_1, ECCurve.SECP_521_R_1)) shouldBe true
        }
        // a curve description alone does not bring operations
        "gets no key generation from Supreme" {
            shouldThrow<UnsupportedCryptoException> { Signer.Ephemeral { ec { curve = DemoCurve } } }
        }
    }
}
