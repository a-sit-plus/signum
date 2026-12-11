package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Exception
import at.asitplus.catchingUnwrapped
import at.asitplus.awesn1.Asn1String
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.pki.Pkcs10CsrAttribute
import at.asitplus.awesn1.crypto.pki.X500AttributeTypeAndValue
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.SignumEncodingHelpers.decodeWith
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1

/**
 * Converts [AttributeTypeAndValue]s to and from ASN.1. Return `null` for unsupported values and throw when a
 * recognised payload is malformed.
 */
interface AttributeTypeAndValueAsn1Provider {
    fun decodeFromAsn1(value: X500AttributeTypeAndValue): AttributeTypeAndValue?
    fun encodeToAsn1(value: AttributeTypeAndValue): X500AttributeTypeAndValue?
}

/**
 * Converts [CsrAttribute]s to and from ASN.1. Return `null` for unsupported values and throw when a
 * recognised payload is malformed.
 */
interface CsrAttributeAsn1Provider {
    fun decodeFromAsn1(value: Pkcs10CsrAttribute): CsrAttribute?
    fun encodeToAsn1(value: CsrAttribute): Pkcs10CsrAttribute?
}

@OptIn(SignumInternals::class)
internal fun decodeAsn1Attribute(source: X500AttributeTypeAndValue): AttributeTypeAndValue =
    decodeWith(
        AttributeTypeAndValueAsn1Provider::decodeFromAsn1,
        { wire, failure -> AttributeTypeAndValue.Unknown(wire.oid, wire, failure) },
    )(source)

/**
 * [AttributeTypeAndValueAsn1Provider] for text-valued attributes. Returns `null` for OIDs it does not handle; a
 * handled OID whose value has no well-defined text (see [directoryStringText]) throws, so that the attribute stays
 * opaque and compares by its exact encoding.
 */
@OptIn(SignumInternals::class)
object AttributeAsn1Provider : AttributeTypeAndValueAsn1Provider {
    override fun decodeFromAsn1(value: X500AttributeTypeAndValue) =
        decodeFromAsn1(value.oid, value.value)

    fun decodeFromAsn1(oid: ObjectIdentifier, value: Asn1Element): AttributeTypeAndValue? {
        if (encoderFor(oid) == null) return null
        val text = value.directoryStringText()
            ?: throw Asn1Exception("The value of $oid has no well-defined text (${value.tag}); it is kept opaque")
        return TextAttributeTypeAndValue(oid, text)
    }

    override fun encodeToAsn1(value: AttributeTypeAndValue): X500AttributeTypeAndValue? {
        if (value !is TextAttributeTypeAndValue) return null
        val encode = encoderFor(value.oid) ?: return null
        return X500AttributeTypeAndValue(value.oid, encode(value.text).encodeToTlv())
    }

    private fun encoderFor(oid: ObjectIdentifier): ((String) -> Asn1String)? = when (oid) {
        AttributeTypeAndValue.OID.domainComponent,
        AttributeTypeAndValue.OID.emailAddress -> { text -> Asn1String.IA5(text) }

        AttributeTypeAndValue.OID.countryName,
        AttributeTypeAndValue.OID.dnQualifier,
        AttributeTypeAndValue.OID.serialNumber,
        AttributeTypeAndValue.OID.telephoneNumber -> { text -> Asn1String.Printable(text) }

        AttributeTypeAndValue.OID.commonName,
        AttributeTypeAndValue.OID.localityName,
        AttributeTypeAndValue.OID.stateOrProvinceName,
        AttributeTypeAndValue.OID.streetAddress,
        AttributeTypeAndValue.OID.organizationName,
        AttributeTypeAndValue.OID.organizationalUnitName,
        AttributeTypeAndValue.OID.title,
        AttributeTypeAndValue.OID.surname,
        AttributeTypeAndValue.OID.name,
        AttributeTypeAndValue.OID.givenName,
        AttributeTypeAndValue.OID.initials,
        AttributeTypeAndValue.OID.generationQualifier,
        AttributeTypeAndValue.OID.userId -> { text -> Asn1String.UTF8(text) }

        else -> null
    }
}

/**
 * The Unicode text of a character string value, or `null` if it has none that is well-defined.
 *
 * Text comes from the string types that carry Unicode (or a subset of it), and only if it decodes without loss:
 * UTF8String, BMPString and UniversalString when awesn1 finds their encoding valid (well-formed UTF-8, UCS-2 and
 * UCS-4 without surrogates), and PrintableString, IA5String, VisibleString and NumericString when they hold ASCII.
 * Their narrower character sets are not enforced, since real certificates break them.
 * Everything else has no well-defined text: TeletexString (whose T.61 semantics no implementation agrees on),
 * GeneralString, GraphicString, VideotexString, non-string values, and invalid content. Such values are compared by
 * their exact encoding, so that two different encodings can never compare equal through a lossy decoding.
 */
internal fun Asn1Element.directoryStringText(): String? {
    val string = catchingUnwrapped { Asn1String.decodeFromTlv(asPrimitive()) }.getOrNull() ?: return null
    return when (string) {
        is Asn1String.UTF8, is Asn1String.BMP, is Asn1String.Universal -> string.takeIf { it.isValid == true }?.value
        is Asn1String.Printable, is Asn1String.IA5, is Asn1String.Visible, is Asn1String.Numeric ->
            string.takeIf { it.rawValue.all { byte -> byte >= 0 } }?.value
        else -> null
    }
}

/** [CsrAttributeAsn1Provider] for the [ExtensionRequest] attribute. A malformed attribute throws. */
object ExtensionRequestCsrProvider : CsrAttributeAsn1Provider {
    override fun decodeFromAsn1(value: Pkcs10CsrAttribute): CsrAttribute? =
        if (value.oid == CsrAttribute.EXTENSION_REQUEST_OID)
            ExtensionRequest(value.value.single().asSequence().map { CertificateExtension.fromAsn1(it) })
        else null

    override fun encodeToAsn1(value: CsrAttribute): Pkcs10CsrAttribute? = when (value) {
        is ExtensionRequest -> Pkcs10CsrAttribute.ExtensionRequest(value.extensions.map { it.asn1.toRepresentation() }, Signum.Der)
        else -> null
    }
}
