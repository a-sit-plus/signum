package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.Asn1OctetString
import at.asitplus.awesn1.Identifiable
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.pki.X509CertificateExtension
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.WithSourceRepresentation
import at.asitplus.signum.indispensable.fromAsn1

// @Service
/**
 * Converts [CertificateExtension]s to and from ASN.1. Return `null` for unsupported values and throw when a
 * recognised payload is malformed.
 *
 * A decoded extension keeps the wire's `oid` and `critical` (take them from the [X509CertificateExtension]), and an
 * encoded one carries the extension's own. Signum checks both directions: a result whose `oid` or `critical` differs
 * counts as a failure of this provider, so decoding falls through to the next provider and finally to
 * [CertificateExtension.Unknown]. Otherwise a forgotten `critical` would hide a critical extension from
 * `criticalExtensionOids`, and a normalized OID would make lookups find an extension the issuer never wrote.
 */
interface CertificateExtensionProvider {
    fun decodeFromAsn1(asn1: X509CertificateExtension): CertificateExtension?
    fun encodeToAsn1(value: CertificateExtension): X509CertificateExtension?
}

/**
 * Certificate extension independent of its encoding format
 */
interface CertificateExtension : Identifiable, WithSourceRepresentation {

    val critical: Boolean

    @SignumInternals
    class Unknown internal constructor(
        source: X509CertificateExtension,
        lookupResult: () -> UnsupportedCryptoException,
    ) : CertificateExtension, ServiceLoader.UnknownShim(source, lookupResult) {
        override val oid = source.oid
        override val critical = source.critical
    }


    companion object {
        operator fun invoke(
            oid: ObjectIdentifier,
            critical: Boolean = false,
            value: ByteArray,
        ): CertificateExtension = fromAsn1(X509CertificateExtension(oid, critical, value))

        operator fun invoke(
            oid: ObjectIdentifier,
            critical: Boolean = false,
            value: Asn1OctetString,
        ): CertificateExtension = fromAsn1(X509CertificateExtension(oid, critical, value))

    }
}
