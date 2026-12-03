package at.asitplus.signum.supreme

import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.installIndispensablePqc
import at.asitplus.signum.supreme.sign.mldsa.installPlatformMlDsa

private val initializePqc by lazy {
    Signum.installSupreme()
    Signum.installIndispensablePqc()
    installPlatformMlDsa()
}

/** Installs Supreme, the ML-DSA ASN.1 formats and the platform's ML-DSA providers. Installation happens once. */
fun Signum.installSupremePqc() {
    initializePqc
}
