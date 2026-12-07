package at.asitplus.signum.examples.core

import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.ShortWeierstrassCurve.Point
import at.asitplus.signum.ecmath.plus
import at.asitplus.signum.ecmath.times
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe

val EcMathExamples by testSuite {

    test("core-ecpoint") {
        // --8<-- [start:core-ecpoint]
        val curve = ECCurve.SECP_384_R_1
    /* (1)! */ val g = curve.generator
    /* (2)! */ val doubled = (g + g).normalize()
    /* (3)! */ val scaled = (2 * g).normalize()
    /* (4)! */ val rebuilt = Point.fromUncompressed(curve, doubled.xBytes, doubled.yBytes)
        // --8<-- [end:core-ecpoint]
        scaled shouldBe doubled
        rebuilt shouldBe doubled
        // 2·G on P-384, from the NIST point multiplication test vectors
        doubled.xBytes.toHex() shouldBe "08d999057ba3d2d969260045c55b97f089025959a6f434d651d207d19fb96e9e4fe0e86ebe0e64f85b96a9c75295df61"
        doubled.yBytes.toHex() shouldBe "8e80f1fa5b1b3cedb7bfe8dffd6dba74b275d875bc6cc43e904e505f256ab4255ffd43e94d39e22d61501e700a940e80"
        (curve.IDENTITY + g).normalize() shouldBe g
    }
}

private fun ByteArray.toHex() = joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
