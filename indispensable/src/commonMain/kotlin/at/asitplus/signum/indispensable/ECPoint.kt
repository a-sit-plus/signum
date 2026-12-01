package at.asitplus.signum.indispensable

/** A point with a curve-specific representation. */
interface ECPoint {
    val curve: ECCurve
}
