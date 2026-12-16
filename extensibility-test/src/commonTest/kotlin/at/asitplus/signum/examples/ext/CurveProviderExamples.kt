package at.asitplus.signum.examples.ext

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.isBuiltIn
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

// --8<-- [start:ext-curve]
/* (1)! */ object DemoCurve : ECCurve {
        override val name = "DEMO_CURVE"
        override val oid = ObjectIdentifier("1.3.6.1.4.1.55555.11.1")
        override val order = ECCurve.SECP_384_R_1.order
        override val cofactor = BigInteger.ONE
    }
// --8<-- [end:ext-curve]

val CurveProviderExamples by matrixSuite {
    Signum.installSupreme()

    "A custom curve" - {
        "is no built-in curve" {
            DemoCurve.isBuiltIn shouldBe false
        }
        // a curve description alone does not bring operations
        "gets no key generation from Supreme" {
            shouldThrow<UnsupportedCryptoException> { Signer.Ephemeral { ec { curve = DemoCurve } } }
        }
    }
}
