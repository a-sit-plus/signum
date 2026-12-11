package at.asitplus.signum.indispensable.ecmath

import at.asitplus.signum.builtInCurves
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PrimeFieldWeierstrassCurve.Point
import com.ionspin.kotlin.bignum.integer.Sign
import com.ionspin.kotlin.bignum.modular.ModularBigInteger
import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.assertions.throwables.shouldThrow
import at.asitplus.testballoon.matrix.*
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import de.infix.testBalloon.framework.core.TestConfig
import kotlin.time.Duration.Companion.minutes
import de.infix.testBalloon.framework.core.testScope

val ECPointTest  by matrixSuite {
    "Equals & hashCode" {
        val p1 = ECCurve.SECP_256_R_1.generator
        p1 shouldBe p1
        p1.hashCode() shouldBe p1.hashCode()

        val p11 = Point.fromXY(ECCurve.SECP_256_R_1, p1.x.residue, p1.y.residue)
        p1 shouldBe p11
        p1.hashCode() shouldBe p11.hashCode()

        val p2 = ECCurve.SECP_521_R_1.generator
        p2 shouldBe p2
        p2.hashCode() shouldBe p2.hashCode()

        p1 shouldNotBe p2
        p1.hashCode() shouldNotBe p2.hashCode()

        val p3 = Point.fromCompressed(ECCurve.SECP_384_R_1, byteArrayOf(0x0a), Sign.POSITIVE)
        p3 shouldBe p3
        p3.hashCode() shouldBe p3.hashCode()
        p3 shouldNotBe p1
        p3.hashCode() shouldNotBe p1.hashCode()

        val p4 = Point.fromCompressed(ECCurve.SECP_384_R_1, byteArrayOf(0x0a), Sign.NEGATIVE)
        p4 shouldBe p4
        p4.hashCode() shouldBe p4.hashCode()
        p4 shouldNotBe p3
        p4.hashCode() shouldNotBe p3.hashCode()

        p3 shouldNotBe ECCurve.SECP_384_R_1.generator
        p3.hashCode() shouldNotBe ECCurve.SECP_384_R_1.generator.hashCode()

        p3 shouldNotBe ECCurve.SECP_384_R_1.IDENTITY
        p3.hashCode() shouldNotBe ECCurve.SECP_384_R_1.IDENTITY.hashCode()
    }
    "Illegal points are rejected" - {
        data(builtInCurves) test { curve ->

            val g = curve.generator
            shouldNotThrowAny { Point.fromXY(curve, g.x, g.y) }
            shouldNotThrowAny { Point.fromXY(curve, g.x.residue, g.y.residue) }
            shouldNotThrowAny { Point.fromXY(curve, g.x, -g.y) }
            shouldNotThrowAny { Point.fromXY(curve, g.x.residue, -(g.y.residue)) }
            shouldNotThrowAny { Point.fromXY(curve, g.x.residue, (-g.y).residue) }

            fun wrongMod(v: ModularBigInteger) =
                ModularBigInteger.creatorForModulo(v.modulus + 1).fromBigInteger(v.residue)

            shouldThrow<IllegalArgumentException> { Point.fromXY(curve, wrongMod(g.x), g.y) }
            shouldThrow<IllegalArgumentException> { Point.fromXY(curve, g.x, wrongMod(g.y)) }
            shouldThrow<IllegalArgumentException> { Point.fromXY(curve, wrongMod(g.x), wrongMod(g.y)) }

            shouldThrow<IllegalArgumentException> { Point.fromXY(curve, g.x + 1, g.y) }
            shouldThrow<IllegalArgumentException> { Point.fromXY(curve, g.x, g.y + 1) }
            shouldThrow<IllegalArgumentException> { Point.fromXY(curve, g.x.residue + 1, g.y.residue) }

            shouldNotThrowAny { Point.fromUncompressed(curve, g.xBytes, g.yBytes) }
            shouldThrow<IllegalArgumentException> { Point.fromUncompressed(curve, g.xBytes, byteArrayOf(0)) }
        }
    }
}
