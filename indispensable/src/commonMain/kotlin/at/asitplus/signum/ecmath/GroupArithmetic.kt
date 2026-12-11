package at.asitplus.signum.ecmath

import at.asitplus.signum.indispensable.PrimeFieldWeierstrassCurve
import com.ionspin.kotlin.bignum.integer.BigInteger

/**
 * The group operations on points of type [P].
 *
 * There are no default implementations: every implementation decides for itself how it multiplies.
 */
@PublishedApi
internal interface GroupArithmetic<P> {
    /** adds [q] to [p] and returns the result */
    fun add(p: P, q: P): P

    /** adds [p] to [p] and returns the result */
    fun double(p: P): P

    /** computes -p */
    fun negate(p: P): P

    /** computes kp, for a public [k] (may run in variable time) */
    fun multiply(k: BigInteger, p: P): P

    /** computes kp by a Montgomery ladder, for a secret [k] */
    fun montgomeryMultiply(k: BigInteger, p: P): P

    /** computes up+vq, for public [u] and [v] */
    fun straussShamir(u: BigInteger, p: P, v: BigInteger, q: P): P
}

/** The group arithmetic of a [PrimeFieldWeierstrassCurve]. */
internal typealias PrimeFieldWeierstrassArithmetic = GroupArithmetic<PrimeFieldWeierstrassCurve.Point>
