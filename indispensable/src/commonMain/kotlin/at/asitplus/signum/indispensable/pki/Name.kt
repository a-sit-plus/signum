package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.Asn1Exception
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.WithSourceRepresentation
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName.Companion.splitRespectingEscapeAndQuotes

/**
 * An [RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280) `Name` (the issuer/subject
 * `RDNSequence`), modelled independently of any concrete encoding.
 */
class Name(
    val relativeDistinguishedNames: List<RelativeDistinguishedName>,
    performValidation: Boolean = true
) : WithSourceRepresentation {
    override val sourceRepresentation = SourceRepresentationStorage()

    init { if (performValidation && relativeDistinguishedNames.any { !it.hasValidStructure() }) throw Asn1Exception("Invalid Name structure.") }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Name) return false
        return (relativeDistinguishedNames == other.relativeDistinguishedNames)
    }

    override fun hashCode() =
        relativeDistinguishedNames.hashCode()

    /**
     * The string representation of RFC 4514 Section 2, for example `CN=Alice,O=Example,C=AT`. Exactly:
     *
     * * The RDNs are written in reverse order: the most specific RDN, the last one of the ASN.1 `RDNSequence`, comes
     *   first. They are separated by `,`, without spaces.
     * * Each RDN is written as [RelativeDistinguishedName.toString] does: its attributes sorted by OID and joined by
     *   `+`.
     * * Each attribute is written as `type=value`. The type is the upper-case short name a registered
     *   [AttributeTypeAndValueProvider] knows (`CN`, `O`, `OU`, `C`, `DC`, `UID`, … and any name a third-party
     *   provider adds), otherwise the dotted OID (`2.5.4.65`).
     * * A value with text keeps every character, escaped as RFC 4514 Section 2.4 prescribes, except for leading and
     *   trailing spaces, which are insignificant and dropped. A value without well-defined text (a TeletexString, an
     *   invalid encoding, a non-string value) is written as `#` followed by the hex of its DER encoding.
     * * The empty name is the empty string.
     *
     * [fromString] parses the result back into an equal name with the same attribute values. It does not restore the
     * ASN.1 string type of a text value (PrintableString, UTF8String, …): encoding uses the type the attribute's
     * provider prefers.
     *
     * The string is a normal form of the syntax, not of the name. Names that are [equal][equals] can have different
     * strings: `CN=Alice` equals `CN=alice`, and `CN=a b` equals `CN=a  b`. Compare names with [equals], never by their
     * strings. The string also depends on the registered providers, because they choose the short names.
     */
    override fun toString(): String = relativeDistinguishedNames.asReversed().joinToString(",")

    companion object {
        val EMPTY = Name(emptyList(), false)

        /**
         * Parses an RFC 4514 string (e.g., `CN=John Doe,O=Company,C=US`). Also accepts the legacy forms of RFC 2253
         * and RFC 1779: quoted values, `;` as separator, spaces around separators and the `OID.` prefix.
         */
        fun fromString(value: String): Name {
            if (value.isEmpty()) return EMPTY

            val rdns = value.splitRespectingEscapeAndQuotes(',', ';').map { rdn ->
                require(rdn.isNotBlank()) { "X500Name contains an empty RDN" }
                RelativeDistinguishedName.fromString(rdn.trimUnescapedWhitespace())
            }

            // RFC 4514 writes the most-specific RDN first, while ASN.1 RDNSequence stores it last.
            return Name(rdns.asReversed())
        }
    }
}
