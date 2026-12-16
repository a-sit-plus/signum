package at.asitplus.signum.examples.core

import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PrimeFieldWeierstrassCurve.Point
import at.asitplus.signum.ecmath.plus
import at.asitplus.signum.ecmath.times
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

/** 2·G on P-384, normalized. */
private fun doubledGenerator() = ECCurve.SECP_384_R_1.generator.let { g -> (g + g).normalize() }

val EcMathExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {

    "The doubled P-384 generator" - {
        "equals the generator times two and rebuilds from its coordinates" {
            // --8<-- [start:core-ecpoint]
            val curve = ECCurve.SECP_384_R_1
        /* (1)! */ val g = curve.generator
        /* (2)! */ val doubled = (g + g).normalize()
        /* (3)! */ val scaled = (2 * g).normalize()
        /* (4)! */ val rebuilt = Point.fromUncompressed(curve, doubled.xBytes, doubled.yBytes)
            // --8<-- [end:core-ecpoint]
            scaled shouldBe doubled
            rebuilt shouldBe doubled
        }
        // 2·G on P-384, from the NIST point multiplication test vectors
        "has the x coordinate of the NIST test vector" {
            doubledGenerator().xBytes.toHex() shouldBe "08d999057ba3d2d969260045c55b97f089025959a6f434d651d207d19fb96e9e4fe0e86ebe0e64f85b96a9c75295df61"
        }
        "has the y coordinate of the NIST test vector" {
            doubledGenerator().yBytes.toHex() shouldBe "8e80f1fa5b1b3cedb7bfe8dffd6dba74b275d875bc6cc43e904e505f256ab4255ffd43e94d39e22d61501e700a940e80"
        }
    }

    "The P-384 generator plus the identity is the generator" {
        val curve = ECCurve.SECP_384_R_1
        (curve.IDENTITY + curve.generator).normalize() shouldBe curve.generator
    }
}

private fun ByteArray.toHex() = joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
