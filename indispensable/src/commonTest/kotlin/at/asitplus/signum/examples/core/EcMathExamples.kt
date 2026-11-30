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
        val curve = ECCurve.SECP_256_R_1
        val g = curve.generator /* (1)! */
        val doubled = (g + g).normalize() /* (2)! */
        val scaled = (2 * g).normalize() /* (3)! */
        val rebuilt = Point.fromUncompressed(curve, doubled.xBytes, doubled.yBytes) /* (4)! */
        // --8<-- [end:core-ecpoint]
        scaled shouldBe doubled
        rebuilt shouldBe doubled
        // 2·G on P-256, from the SEC 2 / NIST test vectors
        doubled.xBytes.toHex() shouldBe "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978"
        doubled.yBytes.toHex() shouldBe "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"
        (curve.IDENTITY + g).normalize() shouldBe g
    }
}

private fun ByteArray.toHex() = joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
