package at.asitplus.signum.indispensable

import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

val SubgroupCheckTest by matrixSuite {

    data(
        "built-in curves",
        listOf(ECCurve.SECP_256_R_1, ECCurve.SECP_384_R_1, ECCurve.SECP_521_R_1),
        nameFn = { it.name },
    ) - { curve ->
        val g = curve.generator
        val offCurveY = g.y + 1

        "generator coordinates construct a point" {
            shouldNotThrowAny { ShortWeierstrassCurve.Point.fromXY(curve, g.x, g.y) }
        }
        "points off the curve are rejected by fromXY, although the subgroup check alone accepts them" {
            curve.isInSubgroupAssumingOnCurve(g.x, offCurveY) shouldBe true
            shouldThrow<IllegalArgumentException> { ShortWeierstrassCurve.Point.fromXY(curve, g.x, offCurveY) }
        }
    }

    "coordinates from another field" - {
        val curve = ECCurve.SECP_256_R_1
        val foreign = ECCurve.SECP_384_R_1.coordinateCreator
        val x = foreign.fromBigInteger(curve.generator.x.toBigInteger())
        val y = foreign.fromBigInteger(curve.generator.y.toBigInteger())

        "are rejected by fromXY" {
            shouldThrow<IllegalArgumentException> { ShortWeierstrassCurve.Point.fromXY(curve, x, y) }
        }
    }
}
