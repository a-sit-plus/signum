package at.asitplus.signum.ecmath

import at.asitplus.signum.indispensable.PrimeFieldWeierstrassCurve.Point
import com.ionspin.kotlin.bignum.integer.BigInteger
import com.ionspin.kotlin.bignum.modular.ModularBigInteger
import kotlin.math.max

/**
 * Complete addition formulas by Renes, Costello and Batina ([eprint 2015/1060](https://eprint.iacr.org/2015/1060.pdf)),
 * in homogeneous coordinates, with variants for different curve parameters. Only [AMinus3] is implemented.
 *
 * The curve must be over a prime field with p > 3 and have no point of order 2 (e.g. prime order).
 */
internal sealed class RcbWeierstrassArithmetic : PrimeFieldWeierstrassArithmetic {

    final override fun negate(p: Point): Point =
        Point.General.unsafeFromXYZ(p.curve, p.homX, -p.homY, p.homZ)

    // TODO: i'm sure this could be smarter (keyword: "comb")
    // i'm also sure this isn't resistant to timing side channels if that is something you care about
    /**
     * Scalar multiplication of [p] by [k].
     *
     * **Not constant-time:** a double-and-add, whose running time depends on the number of set bits and the bit length
     * of the scalar.
     */
    final override fun multiply(k: BigInteger, p: Point): Point {
        var o = p
        var sum = if (k.bitAt(0)) p else p.curve.IDENTITY
        /* double-and-add */
        for (i in 1L..<k.bitLength()) {
            /* we double o on each iteration (it is (2^i)*p) */
            o = double(o)
            /* and decide whether to add it based on the bit */
            if (k.bitAt(i)) sum = add(sum, o)
        }
        return sum
    }

    /**
     * Computes kp with a Montgomery ladder. **Not constant-time**: the number of steps follows the bit length of [k],
     * and the big-integer arithmetic takes variable time.
     */
    final override fun montgomeryMultiply(k: BigInteger, p: Point): Point {
        var r0 = p
        var r1 = double(p)
        var i = k.bitLength().toLong() - 1
        while (--i >= 0) {
            if (k.bitAt(i)) {
                r0 = add(r0, r1)
                r1 = double(r1)
            } else {
                r1 = add(r0, r1)
                r0 = double(r0)
            }
        }
        return if (k.isZero()) p.curve.IDENTITY else r0
    }

    /** computes uP+vQ (Strauss–Shamir) */
    final override fun straussShamir(u: BigInteger, p: Point, v: BigInteger, q: Point): Point {
        val h = add(p, q)
        val uL = u.bitLength()
        val vL = v.bitLength()
        var i = max(uL, vL).toLong() - 1
        var r = if (uL > vL) p else if (uL < vL) q else h
        while (--i >= 0) {
            r = double(r)
            val b = u.bitAt(i)
            val c = v.bitAt(i)
            if (b && c) r = add(r, h)
            else if (b) r = add(r, p)
            else if (c) r = add(r, q)
        }
        return if (u.isZero() and v.isZero()) p.curve.IDENTITY else r
    }

    /** Algorithms 4 and 6 of RCB 2015, for curves with `a = -3`. */
    object AMinus3 : RcbWeierstrassArithmetic() {

        /** adds [q] to [p] and returns the result */
        /* Algorithm 4 from https://eprint.iacr.org/2015/1060.pdf */
        override fun add(p: Point, q: Point): Point {
            require(p.curve === q.curve)
            val curve = p.curve
            val b = curve.b
            val X1 = p.homX
            val Y1 = p.homY
            val Z1 = p.homZ
            val X2 = q.homX
            val Y2 = q.homY
            val Z2 = q.homZ
            var t0: ModularBigInteger
            var t1: ModularBigInteger
            var t2: ModularBigInteger
            var t3: ModularBigInteger
            var t4: ModularBigInteger
            var X3: ModularBigInteger
            var Y3: ModularBigInteger
            var Z3: ModularBigInteger
            /*  1. */ t0 = X1 * X2
            /*  2. */ t1 = Y1 * Y2
            /*  3. */ t2 = Z1 * Z2
            /*  4. */ t3 = X1 + Y1
            /*  5. */ t4 = X2 + Y2
            /*  6. */ t3 = t3 * t4
            /*  7. */ t4 = t0 + t1
            /*  8. */ t3 = t3 - t4
            /*  9. */ t4 = Y1 + Z1
            /* 10. */ X3 = Y2 + Z2
            /* 11. */ t4 = t4 * X3
            /* 12. */ X3 = t1 + t2
            /* 13. */ t4 = t4 - X3
            /* 14. */ X3 = X1 + Z1
            /* 15. */ Y3 = X2 + Z2
            /* 16. */ X3 = X3 * Y3
            /* 17. */ Y3 = t0 + t2
            /* 18. */ Y3 = X3 - Y3
            /* 19. */ Z3 = b * t2
            /* 20. */ X3 = Y3 - Z3
            /* 21. */ Z3 = X3 + X3
            /* 22. */ X3 = X3 + Z3
            /* 23. */ Z3 = t1 - X3
            /* 24. */ X3 = t1 + X3
            /* 25. */ Y3 = b * Y3
            /* 26. */ t1 = t2 + t2
            /* 27. */ t2 = t1 + t2
            /* 28. */ Y3 = Y3 - t2
            /* 29. */ Y3 = Y3 - t0
            /* 30. */ t1 = Y3 + Y3
            /* 31. */ Y3 = t1 + Y3
            /* 32. */ t1 = t0 + t0
            /* 33. */ t0 = t1 + t0
            /* 34. */ t0 = t0 - t2
            /* 35. */ t1 = t4 * Y3
            /* 36. */ t2 = t0 * Y3
            /* 37. */ Y3 = X3 * Z3
            /* 38. */ Y3 = Y3 + t2
            /* 39. */ X3 = t3 * X3
            /* 40. */ X3 = X3 - t1
            /* 41. */ Z3 = t4 * Z3
            /* 42. */ t1 = t3 * t0
            /* 43. */ Z3 = Z3 + t1
            return Point.General.unsafeFromXYZ(curve, X3, Y3, Z3)
        }

        /** adds [p] to [p] and returns the result */
        /* Algorithm 6 from https://eprint.iacr.org/2015/1060.pdf */
        override fun double(p: Point): Point {
            val curve = p.curve
            val b = curve.b
            val X = p.homX
            val Y = p.homY
            val Z = p.homZ
            var t0: ModularBigInteger
            var t1: ModularBigInteger
            var t2: ModularBigInteger
            var t3: ModularBigInteger
            var X3: ModularBigInteger
            var Y3: ModularBigInteger
            var Z3: ModularBigInteger
            /*  1. */ t0 = X * X
            /*  2. */ t1 = Y * Y
            /*  3. */ t2 = Z * Z
            /*  4. */ t3 = X * Y
            /*  5. */ t3 = t3 + t3
            /*  6. */ Z3 = X * Z
            /*  7. */ Z3 = Z3 + Z3
            /*  8. */ Y3 = b * t2
            /*  9. */ Y3 = Y3 - Z3
            /* 10. */ X3 = Y3 + Y3
            /* 11. */ Y3 = X3 + Y3
            /* 12. */ X3 = t1 - Y3
            /* 13. */ Y3 = t1 + Y3
            /* 14. */ Y3 = X3 * Y3
            /* 15. */ X3 = X3 * t3
            /* 16. */ t3 = t2 + t2
            /* 17. */ t2 = t2 + t3
            /* 18. */ Z3 = b * Z3
            /* 19. */ Z3 = Z3 - t2
            /* 20. */ Z3 = Z3 - t0
            /* 21. */ t3 = Z3 + Z3
            /* 22. */ Z3 = Z3 + t3
            /* 23. */ t3 = t0 + t0
            /* 24. */ t0 = t3 + t0
            /* 25. */ t0 = t0 - t2
            /* 26. */ t0 = t0 * Z3
            /* 27. */ Y3 = Y3 + t0
            /* 28. */ t0 = Y * Z
            /* 29. */ t0 = t0 + t0
            /* 30. */ Z3 = t0 * Z3
            /* 31. */ X3 = X3 - Z3
            /* 32. */ Z3 = t0 * t1
            /* 33. */ Z3 = Z3 + Z3
            /* 34. */ Z3 = Z3 + Z3
            return Point.General.unsafeFromXYZ(curve, X3, Y3, Z3)
        }
    }
}
