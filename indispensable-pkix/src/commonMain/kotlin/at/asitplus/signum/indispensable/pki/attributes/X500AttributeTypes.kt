package at.asitplus.signum.indispensable.pki.attributes

import at.asitplus.awesn1.Identifiable
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.pki.X500AttributeTypeAndValue
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.declineOnMalformedPublicEncoding
import at.asitplus.signum.indispensable.pki.AttributeAsn1Provider
import at.asitplus.signum.indispensable.pki.AttributeTypeAndValue
import at.asitplus.signum.indispensable.pki.AttributeTypeAndValueAsn1Provider
import at.asitplus.signum.indispensable.pki.AttributeTypeAndValueProvider
import at.asitplus.signum.indispensable.pki.AttributeTypeAndValueProvider.*
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.TextAttributeTypeAndValue
import at.asitplus.signum.indispensable.pki.wellKnownAttributeOidForAlias

/** Typed semantic X.500 attributes installed by the PKIX providers. */
class CommonName(text: String) : TextAttributeTypeAndValue(Companion.oid, text) {
    companion object : Identifiable{
        override val oid = AttributeTypeAndValue.OID.commonName
    }
}

/**
 * All [CommonName] attributes of this [Name], in encoding order. This includes attributes of multi-valued
 * relative distinguished names. Empty if the name contains no common name.
 *
 * Attributes are only decoded into [CommonName] while the PKIX providers are installed
 * (see `Signum.installPkix()`); otherwise, they remain generic attributes and are not listed.
 */
val Name.commonNames: List<CommonName>
    get() = relativeDistinguishedNames.flatMap { it.attrsAndValues }.filterIsInstance<CommonName>()

/** Text-valued attribute of type `countryName`, holding [text]. */
class Country(text: String) : TextAttributeTypeAndValue(Companion.oid, text) {
    companion object : Identifiable{
        override val oid = AttributeTypeAndValue.OID.countryName
    }
}

/** Text-valued attribute of type `localityName`, holding [text]. */
class Locality(text: String) : TextAttributeTypeAndValue(Companion.oid, text) {
    companion object : Identifiable{
        override val oid = AttributeTypeAndValue.OID.localityName
    }
}

/** Text-valued attribute of type `stateOrProvinceName`, holding [text]. */
class StateOrProvince(text: String) : TextAttributeTypeAndValue(Companion.oid, text) {
    companion object : Identifiable{
        override val oid = AttributeTypeAndValue.OID.stateOrProvinceName
    }
}

/** Text-valued attribute of type `organizationName`, holding [text]. */
class Organization(text: String) : TextAttributeTypeAndValue(Companion.oid, text) {
    companion object : Identifiable{
        override val oid = AttributeTypeAndValue.OID.organizationName
    }
}

/** Text-valued attribute of type `organizationalUnitName`, holding [text]. */
class OrganizationalUnit(text: String) : TextAttributeTypeAndValue(Companion.oid, text) {
    companion object : Identifiable{
        override val oid = AttributeTypeAndValue.OID.organizationalUnitName
    }
}

/** Text-valued attribute of type `title`, holding [text]. */
class Title(text: String) : TextAttributeTypeAndValue(Companion.oid, text) {
    companion object : Identifiable{
        override val oid = AttributeTypeAndValue.OID.title
    }
}

/** Text-valued attribute of type `streetAddress`, holding [text]. */
class Street(text: String) : TextAttributeTypeAndValue(Companion.oid, text) {
    companion object : Identifiable{
        override val oid = AttributeTypeAndValue.OID.streetAddress
    }
}

/** Text-valued attribute of type `domainComponent`, holding [text]. */
class DomainComponent(text: String) : TextAttributeTypeAndValue(Companion.oid, text) {
    companion object : Identifiable{
        override val oid = AttributeTypeAndValue.OID.domainComponent
    }
}

/** Text-valued attribute of type `dnQualifier`, holding [text]. */
class DistinguishedNameQualifier(text: String) : TextAttributeTypeAndValue(Companion.oid, text) {
    companion object : Identifiable{
        override val oid = AttributeTypeAndValue.OID.dnQualifier
    }
}

/** Text-valued attribute of type `surname`, holding [text]. */
class Surname(text: String) : TextAttributeTypeAndValue(Companion.oid, text) {
    companion object : Identifiable{
        override val oid = AttributeTypeAndValue.OID.surname
    }
}

/** Text-valued attribute of type `givenName`, holding [text]. */
class GivenName(text: String) : TextAttributeTypeAndValue(Companion.oid, text) {
    companion object : Identifiable{
        override val oid = AttributeTypeAndValue.OID.givenName
    }
}

/** Text-valued attribute of type `initials`, holding [text]. */
class Initials(text: String) : TextAttributeTypeAndValue(Companion.oid, text) {
    companion object : Identifiable{
        override val oid = AttributeTypeAndValue.OID.initials
    }
}

/** Text-valued attribute of type `generationQualifier`, holding [text]. */
class Generation(text: String) : TextAttributeTypeAndValue(Companion.oid, text) {
    companion object : Identifiable{
        override val oid = AttributeTypeAndValue.OID.generationQualifier
    }
}

/** Text-valued attribute of type `emailAddress`, holding [text]. */
class EmailAddress(text: String) : TextAttributeTypeAndValue(Companion.oid, text) {
    companion object : Identifiable{
        override val oid = AttributeTypeAndValue.OID.emailAddress
    }
}

/** Text-valued attribute of type `userId`, holding [text]. */
class UserId(text: String) : TextAttributeTypeAndValue(Companion.oid, text) {
    companion object : Identifiable{
        override val oid = AttributeTypeAndValue.OID.userId
    }
}

/** Text-valued attribute of type `serialNumber`, holding [text]. */
class SerialNumber(text: String) : TextAttributeTypeAndValue(Companion.oid, text) {
    companion object : Identifiable{
        override val oid = AttributeTypeAndValue.OID.serialNumber
    }
}

/** Text-valued attribute of type `telephoneNumber`, holding [text]. */
class TelephoneNumber(text: String) : TextAttributeTypeAndValue(Companion.oid, text) {
    companion object : Identifiable{
        override val oid = AttributeTypeAndValue.OID.telephoneNumber
    }
}

@OptIn(SignumInternals::class)
internal object PkixAttributeTypeAndValueProvider :
    AttributeTypeAndValueProvider, AttributeTypeAndValueAsn1Provider {

    override fun decodeATV(key: Key, value: Value): AttributeTypeAndValue? {
        if (value !is StringValue) return null
        val oid = when (key) {
            is OID -> key.oid
            is StringAlias -> wellKnownAttributeOidForAlias(key.str) ?: return null
        }
        val construct = constructorFor(oid) ?: return null
        return declineOnMalformedPublicEncoding("attribute $oid") { construct(value.str) }
    }

    override fun decodeFromAsn1(value: X500AttributeTypeAndValue): AttributeTypeAndValue? {
        val construct = constructorFor(value.oid) ?: return null
        val attribute = AttributeAsn1Provider.decodeFromAsn1(value) as? TextAttributeTypeAndValue ?: return null
        return declineOnMalformedPublicEncoding("attribute ${value.oid}") { construct(attribute.text) }
    }

    // Both encoders fall through to the core's standard text and ASN.1 providers.
    override fun encodeATV(atv: AttributeTypeAndValue): Pair<Key, Value>? = null
    override fun encodeToAsn1(value: AttributeTypeAndValue): X500AttributeTypeAndValue? = null

    private fun constructorFor(oid: ObjectIdentifier): ((String) -> TextAttributeTypeAndValue)? = when (oid) {
        CommonName.oid -> ::CommonName
        Country.oid -> ::Country
        Locality.oid -> ::Locality
        StateOrProvince.oid -> ::StateOrProvince
        Organization.oid -> ::Organization
        OrganizationalUnit.oid -> ::OrganizationalUnit
        Title.oid -> ::Title
        Street.oid -> ::Street
        DomainComponent.oid -> ::DomainComponent
        DistinguishedNameQualifier.oid -> ::DistinguishedNameQualifier
        Surname.oid -> ::Surname
        GivenName.oid -> ::GivenName
        Initials.oid -> ::Initials
        Generation.oid -> ::Generation
        EmailAddress.oid -> ::EmailAddress
        UserId.oid -> ::UserId
        SerialNumber.oid -> ::SerialNumber
        TelephoneNumber.oid -> ::TelephoneNumber
        else -> null
    }
}
