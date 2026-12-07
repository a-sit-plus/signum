package at.asitplus.signum.supreme

import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.installIndispensableMlDsa
import at.asitplus.signum.supreme.sign.mldsa.installPlatformMlDsa

private val initializeMlDsa by lazy {
    Signum.installSupreme()
    Signum.installIndispensableMlDsa()
    installPlatformMlDsa()
}

/** Installs Supreme, the ML-DSA ASN.1 formats and the platform's ML-DSA providers. Installation happens once. */
fun Signum.installSupremeMlDsa() {
    initializeMlDsa
}
