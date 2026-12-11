package at.asitplus.signum.ecmath

import at.asitplus.signum.indispensable.PrimeFieldWeierstrassCurve.Point
import at.asitplus.signum.indispensable.arithmetic
import com.ionspin.kotlin.bignum.integer.BigInteger
import com.ionspin.kotlin.bignum.modular.ModularBigInteger

/** adds `other` to `this` and returns the result */
operator fun Point.plus(other: Point): Point {
    require(this.curve === other.curve)
    return curve.arithmetic.add(this, other)
}

/** adds `this` to `this` and returns the result */
fun Point.double(): Point = curve.arithmetic.double(this)

@Suppress("NOTHING_TO_INLINE")
inline operator fun Point.unaryPlus() = this

@Suppress("NOTHING_TO_INLINE")
inline operator fun Point.unaryMinus() =
    curve.arithmetic.negate(this)

@Suppress("NOTHING_TO_INLINE")
inline operator fun Point.Normalized.unaryMinus() =
    curve.arithmetic.negate(this).normalize()

@Suppress("NOTHING_TO_INLINE")
inline operator fun Point.minus(other: Point) = this + (-other)

/**
 * Scalar multiplication of [point] by this number. Requires a built-in curve.
 *
 * **Not constant-time:** a double-and-add, whose running time depends on the number of set bits and the bit length of
 * the scalar. Do not let anyone time it on a secret scalar.
 */
operator fun BigInteger.times(point: Point): Point =
    point.curve.arithmetic.multiply(this, point)

@Suppress("NOTHING_TO_INLINE")
inline operator fun Int.times(point: Point) =
    BigInteger.fromInt(this).times(point)

@Suppress("NOTHING_TO_INLINE")
inline operator fun Long.times(point: Point) =
    BigInteger.fromLong(this).times(point)

@Suppress("NOTHING_TO_INLINE")
inline operator fun UInt.times(point: Point) =
    BigInteger.fromUInt(this).times(point)

@Suppress("NOTHING_TO_INLINE")
inline operator fun ULong.times(point: Point) =
    BigInteger.fromULong(this).times(point)

@Suppress("NOTHING_TO_INLINE")
inline operator fun ModularBigInteger.times(point: Point): Point {
    require(this.modulus == point.curve.order)
    return this.residue.times(point)
}

/* these are intentionally not operator functions! */
@Suppress("NOTHING_TO_INLINE")
inline fun Point.times(v: BigInteger) = v * this

@Suppress("NOTHING_TO_INLINE")
inline fun Point.times(v: ModularBigInteger) = v * this

@Suppress("NOTHING_TO_INLINE")
inline fun Point.times(v: Int) = v * this

@Suppress("NOTHING_TO_INLINE")
inline fun Point.times(v: UInt) = v * this

@Suppress("NOTHING_TO_INLINE")
inline fun Point.times(v: Long) = v * this

@Suppress("NOTHING_TO_INLINE")
inline fun Point.times(v: ULong) = v * this

/** computes uG+vQ */
fun straussShamir(u: BigInteger, G: Point, v: BigInteger, Q: Point): Point =
    G.curve.arithmetic.straussShamir(u, G, v, Q)

/**
 * Computes kP with a Montgomery ladder. **Not constant-time**: the number of steps follows the bit length of [k], and
 * the big-integer arithmetic takes variable time.
 */
fun montgomeryMul(k: BigInteger, P: Point): Point =
    P.curve.arithmetic.montgomeryMultiply(k, P)
