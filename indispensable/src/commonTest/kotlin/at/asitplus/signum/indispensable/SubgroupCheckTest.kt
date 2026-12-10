package at.asitplus.signum.indispensable

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import com.ionspin.kotlin.bignum.modular.ModularBigInteger
import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

/**
 * secp112r2 (SEC 2 v1, Section 2.2.2), a real short-Weierstrass curve with cofactor 4.
 * It is insecure and only serves to test subgroup checks. The OID is a private test arc.
 */
private object Secp112r2 : ShortWeierstrassCurve {
    override val name = "secp112r2"
    override val oid = ObjectIdentifier("1.3.6.1.4.1.55555.20.1")
    override val modulus = BigInteger.parseString("db7c2abf62e35e668076bead208b", 16)
    override val order = BigInteger.parseString("36df0aafd8b8d7597ca10520d04b", 16)
    override val cofactor = 4
    override val coordinateCreator = ModularBigInteger.creatorForModulo(modulus)
    override val scalarCreator = ModularBigInteger.creatorForModulo(order)
    override val a = coordinateCreator.parseString("6127c24c05f38a0aaaf65c0ef02c", 16)
    override val b = coordinateCreator.parseString("51def1815db5ed74fcc34c85d709", 16)
    val gx = coordinateCreator.parseString("4ba30ab5e892b4e1649dd0928643", 16)
    val gy = coordinateCreator.parseString("adcd46f5882e3747def36e956e97", 16)
    override val generator by lazy { ShortWeierstrassCurve.Point.fromXY(this, gx, gy) }

    /** `order · (x, y) == O`, in affine arithmetic, since Signum's arithmetic supports the built-in curves only. */
    override fun isInSubgroupAssumingOnCurve(x: ModularBigInteger, y: ModularBigInteger) =
        times(order, Affine(x, y)) == null

    class Affine(val x: ModularBigInteger, val y: ModularBigInteger)

    /** `null` is the point at infinity. */
    private fun add(p: Affine?, q: Affine?): Affine? {
        if (p == null) return q
        if (q == null) return p
        val lambda = if (p.x == q.x) {
            if ((p.y + q.y) == coordinateCreator.ZERO) return null
            (p.x * p.x * 3 + a) / (p.y * 2)
        } else {
            (q.y - p.y) / (q.x - p.x)
        }
        val x = lambda * lambda - p.x - q.x
        return Affine(x, lambda * (p.x - x) - p.y)
    }

    private fun times(k: BigInteger, p: Affine?): Affine? {
        var result: Affine? = null
        for (i in k.bitLength() - 1 downTo 0) {
            result = add(result, result)
            if (k.bitAt(i.toLong())) result = add(result, p)
        }
        return result
    }

    /** The first point on the curve (by x coordinate) that lies outside the prime-order subgroup. */
    val outsider: Affine by lazy {
        generateSequence(coordinateCreator.ONE) { it + 1 }.firstNotNullOf { x ->
            val rhs = x * x * x + a * x + b
            val y = rhs.pow((modulus + 1) / 4) // p ≡ 3 (mod 4)
            Affine(x, y).takeIf { y * y == rhs && !isInSubgroupAssumingOnCurve(x, y) }
        }
    }
}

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

    "curve with cofactor 4" - {
        val curve = Secp112r2
        val outsider = curve.outsider

        "generator coordinates construct a point" {
            curve.generator.x shouldBe curve.gx
        }
        "points outside the subgroup fail the subgroup check" {
            curve.isInSubgroupAssumingOnCurve(outsider.x, outsider.y) shouldBe false
        }
        "points outside the subgroup are rejected by fromXY" {
            shouldThrow<IllegalArgumentException> { ShortWeierstrassCurve.Point.fromXY(curve, outsider.x, outsider.y) }
        }
        "points outside the subgroup are rejected by fromUncompressed" {
            shouldThrow<IllegalArgumentException> {
                ShortWeierstrassCurve.Point.fromUncompressed(curve, outsider.x.toByteArray(), outsider.y.toByteArray())
            }
        }
    }
}
