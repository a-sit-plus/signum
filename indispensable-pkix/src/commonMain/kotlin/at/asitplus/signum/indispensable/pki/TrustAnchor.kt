package at.asitplus.signum.indispensable.pki

import at.asitplus.signum.HazardousMaterials
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.PublicKey as SignumPublicKey
import at.asitplus.signum.indispensable.pki.Certificate as X509Certificate
import at.asitplus.signum.indispensable.pki.extn.NameConstraints

/**
 * Represents a trusted certificate authority (TrustAnchor), which can be specified either
 * as an [X509Certificate], or as a distinguished name along with a public key.
 *
 * Both forms supply trusted input to path validation; the certificate is not itself a path member:
 * [RFC 5280 6.1.1(d)](https://www.rfc-editor.org/rfc/rfc5280.html#section-6.1.1).
 * Certificate-form anchors also expose name constraints as initial inputs, a local policy allowed by
 * [RFC 6818 section 4](https://www.rfc-editor.org/rfc/rfc6818.html#section-4).
 * Extra anchor/issuance checks can be imposed by custom validators.
 *
 * This is a pure data model; it performs no signature verification itself.
 */
sealed class TrustAnchor {

    abstract val publicKey: SignumPublicKey
    abstract val principal: Name?
    abstract val nameConstraints: NameConstraints?
    open val cert: X509Certificate? = null

    /**
     * Trusts [cert] itself.
     *
     * @throws UnsupportedCryptoException if [cert] has a name constraints extension that did not decode to
     * [NameConstraints]: it is malformed, or `Signum.installPkix()` was not called
     */
    class Certificate(
        override val cert: X509Certificate
    ) : TrustAnchor() {

        override val publicKey: SignumPublicKey = cert.publicKey

        override val principal: Name = cert.tbsCertificate.subjectName

        // An unreadable constraint must not look like an absent one, or the anchor would be trusted without limits.
        @OptIn(SignumInternals::class)
        override val nameConstraints: NameConstraints? =
            when (val extension = cert.tbsCertificate.extensions.firstOrNull { it.oid == NameConstraints.oid }) {
                null -> null
                is NameConstraints -> extension
                else -> throw UnsupportedCryptoException(
                    "The trust anchor's name constraints cannot be interpreted",
                    (extension as? ServiceLoader.UnknownShim)?.lookupResult,
                )
            }
    }

    class PublicKey(
        override val publicKey: SignumPublicKey,
        override val principal: Name?,
        override val nameConstraints: NameConstraints? = null
    ) : TrustAnchor() {

        @HazardousMaterials("Unnamed trust anchor: only use when a raw key truly makes sense.")
        constructor(publicKey: SignumPublicKey) : this(publicKey, null)
    }

    fun matchesCertificate(cert: X509Certificate): Boolean {
        this.cert?.let { return it == cert }

        val sameKey = runCatching { this.publicKey == cert.publicKey }.getOrElse { false }
        //TODO: probably should not match on raw pubkey
        val samePrincipal = this.principal == cert.tbsCertificate.subjectName
        return sameKey && samePrincipal
    }
}
