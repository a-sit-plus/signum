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

    override fun toString() = "Name(RDNs=${relativeDistinguishedNames.joinToString()})"

    /**
     * Writes this name as an RFC 4514 string: the most specific RDN first, the attributes of a multi-valued RDN
     * sorted by OID. Parsing the result with [fromString] gives back every attribute value (leading and trailing
     * spaces aside, which are insignificant); see [AttributeTypeAndValue.toRfc4514String].
     */
    fun toRfc4514String(): String =
        relativeDistinguishedNames.asReversed().joinToString(",") { rdn ->
            rdn.attrsAndValues
                .sortedBy { it.oid }
                .joinToString("+") { atv -> atv.toRfc4514String() }
        }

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
