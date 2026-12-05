package at.asitplus.signum.indispensable

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.sign.Asn1SignatureAlgorithmProvider
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaAsn1Provider

private val initializeMlDsa by lazy {
    Signum.installIndispensable()
    ServiceLoader.register<Asn1PublicKeyFormatProvider>(MlDsaAsn1Provider)
    ServiceLoader.register<Asn1PrivateKeyFormatProvider>(MlDsaAsn1Provider)
    ServiceLoader.register<Asn1SignatureAlgorithmProvider>(MlDsaAsn1Provider)
    ServiceLoader.register<SignatureFormatProvider>(MlDsaAsn1Provider)
}

/** Installs Indispensable and adds ML-DSA ASN.1 formats. Installation happens once. */
fun Signum.installIndispensableMlDsa() {
    initializeMlDsa
}
