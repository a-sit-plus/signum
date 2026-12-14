package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.KnownOIDs
import at.asitplus.awesn1.issuerAltName_2_5_29_18
import at.asitplus.awesn1.subjectAltName_2_5_29_17
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.pki.x500.IPAddressName

/**
 * An `iPAddress` name in an alternative name holds 4 or 16 octets (RFC 5280 Section 4.2.1.6). The 8- and 32-octet
 * address-plus-mask form belongs to name constraints ([GeneralSubtree.base]) only.
 */
private fun requirePlainIpAddresses(names: List<GeneralName>) = require(
    names.none { it is IPAddressName && it.rawBytes.size != 4 && it.rawBytes.size != 16 }
) { "An iPAddress in an alternative name must be a plain IPv4 or IPv6 address, without a mask" }

/** The Subject Alternative Name extension ([RFC 5280, Section 4.2.1.6](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.6)), holding its [generalNames]. */
data class SubjectAlternativeName(
    override val generalNames: List<GeneralName>,
    override val critical: Boolean = false,
) : AlternativeNamesExtension {
    override val oid get() = KnownOIDs.subjectAltName_2_5_29_17
    override val sourceRepresentation = SourceRepresentationStorage()
    init { requirePlainIpAddresses(generalNames) }
}

/** The Issuer Alternative Name extension ([RFC 5280, Section 4.2.1.7](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.7)), holding its [generalNames]. */
data class IssuerAlternativeName(
    override val generalNames: List<GeneralName>,
    override val critical: Boolean = false,
) : AlternativeNamesExtension {
    override val oid get() = KnownOIDs.issuerAltName_2_5_29_18
    override val sourceRepresentation = SourceRepresentationStorage()
    init { requirePlainIpAddresses(generalNames) }
}
