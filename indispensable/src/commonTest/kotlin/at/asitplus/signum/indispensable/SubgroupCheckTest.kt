package at.asitplus.signum.indispensable

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import com.ionspin.kotlin.bignum.modular.ModularBigInteger
import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

/**
 * BLS12-381 G1 (`y² = x³ + 4`), a short-Weierstrass curve with cofactor h ≈ 2¹²⁶.
 * Parameters from https://std.neuromancer.sk/bls/BLS12-381.
 */
private object Bls12381G1 : PrimeFieldWeierstrassCurve {
    override val name = "BLS12-381 G1"

    /** Made-up OID from a private test arc: BLS12-381 has no standardized OID. */
    override val oid = ObjectIdentifier("1.3.6.1.4.1.55555.20.1")

    override val modulus = BigInteger.parseString(
        "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab", 16
    )
    override val order = BigInteger.parseString("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001", 16)
    override val cofactor = BigInteger.parseString("396c8c005555e1568c00aaab0000aaab", 16)
    override val coordinateCreator = ModularBigInteger.creatorForModulo(modulus)
    override val scalarCreator = ModularBigInteger.creatorForModulo(order)
    override val a = coordinateCreator.ZERO
    override val b = coordinateCreator.fromInt(4)
    val gx = coordinateCreator.parseString(
        "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb", 16
    )
    val gy = coordinateCreator.parseString(
        "08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1", 16
    )
    override val generator by lazy { PrimeFieldWeierstrassCurve.Point.fromXY(this, gx, gy) }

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

    /** `(0, 2)` lies on `y² = x³ + 4` and has order 3, so it lies outside the prime-order subgroup. */
    val outsider = Affine(coordinateCreator.ZERO, coordinateCreator.fromInt(2))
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
            shouldNotThrowAny { PrimeFieldWeierstrassCurve.Point.fromXY(curve, g.x, g.y) }
        }
        "points off the curve are rejected by fromXY, although the subgroup check alone accepts them" {
            curve.isInSubgroupAssumingOnCurve(g.x, offCurveY) shouldBe true
            shouldThrow<IllegalArgumentException> { PrimeFieldWeierstrassCurve.Point.fromXY(curve, g.x, offCurveY) }
        }
    }

    "coordinates from another field" - {
        val curve = ECCurve.SECP_256_R_1
        val foreign = ECCurve.SECP_384_R_1.coordinateCreator
        val x = foreign.fromBigInteger(curve.generator.x.toBigInteger())
        val y = foreign.fromBigInteger(curve.generator.y.toBigInteger())

        "are rejected by fromXY" {
            shouldThrow<IllegalArgumentException> { PrimeFieldWeierstrassCurve.Point.fromXY(curve, x, y) }
        }
    }

    "BLS12-381 G1" - {
        val curve = Bls12381G1
        val outsider = curve.outsider

        "cofactor does not fit an Int" {
            (curve.cofactor > BigInteger.fromInt(Int.MAX_VALUE)) shouldBe true
        }
        "generator coordinates construct a point" {
            curve.generator.x shouldBe curve.gx
        }
        "a point of order 3 fails the subgroup check" {
            curve.isInSubgroupAssumingOnCurve(outsider.x, outsider.y) shouldBe false
        }
        "a point of order 3 is rejected by fromXY" {
            shouldThrow<IllegalArgumentException> { PrimeFieldWeierstrassCurve.Point.fromXY(curve, outsider.x, outsider.y) }
        }
        "a point of order 3 is rejected by fromUncompressed" {
            shouldThrow<IllegalArgumentException> {
                PrimeFieldWeierstrassCurve.Point.fromUncompressed(curve, outsider.x.toByteArray(), outsider.y.toByteArray())
            }
        }
        "has no EC arithmetic" {
            shouldThrow<UnsupportedCryptoException> { curve.arithmetic }
        }
    }
}
