package at.asitplus.signum

import at.asitplus.signum.indispensable.ECCurve

/** The built-in curves. [ECCurve.entries] may also contain curves contributed by providers. */
internal val builtInCurves = listOf(ECCurve.SECP_256_R_1, ECCurve.SECP_384_R_1, ECCurve.SECP_521_R_1)
