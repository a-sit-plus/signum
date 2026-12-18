package at.asitplus.signum.indispensable.pki.validate

import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.ExperimentalPkiApi
import at.asitplus.signum.indispensable.pki.TrustAnchor

import at.asitplus.signum.indispensable.pki.CertificateChain

/** Builds the candidate certificate chains that are subsequently checked by a [CertificateChainValidator]. */
@ExperimentalPkiApi
fun interface ChainConstructor {
    /** Builds the candidate chains for [chain] in the given validation [context], each paired with a [TrustAnchor]. */
    suspend fun buildChains(
        chain: CertificateChain,
        context: CertificateValidationContext
    ): Sequence<AnchoredCertificateChain>
}

/** A certificate [chain] together with the [trustAnchor] it was built up to. */
@ExperimentalPkiApi
class AnchoredCertificateChain(
    chain: CertificateChain,
    val trustAnchor: TrustAnchor
){

    /** The chain ordered from trust anchor to leaf (reverse of the conventional leaf-first order). */
    val validationPath : ValidationPath = ValidationPath(chain)

    /** The chain ordered from trust anchor to leaf (reverse of the conventional leaf-first order). */
    class ValidationPath(chain: CertificateChain): Sequence<Certificate> by chain.asReversed().asSequence()
}

