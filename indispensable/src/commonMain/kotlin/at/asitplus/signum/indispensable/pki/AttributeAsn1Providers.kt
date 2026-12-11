package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.Asn1Primitive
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

private inline fun ByteArray.asciiIf(allowed: (Char) -> Boolean): String? {
    val chars = CharArray(size)
    for (i in indices) {
        val c = (this[i].toInt() and 0xFF).toChar()
        if (!allowed(c)) return null
        chars[i] = c
    }
    return chars.concatToString()
}

/**
 * The Unicode text of a character string value, or `null` if it has none that is well-defined.
 *
 * Text comes from the string types that carry Unicode (or a subset of it), and only if it decodes without loss:
 * PrintableString, IA5String, VisibleString and NumericString hold ASCII (their narrower character sets are not
 * enforced, since real certificates break them), UTF8String is well-formed UTF-8, BMPString is UCS-2 without
 * surrogates, and UniversalString is UCS-4 without surrogates.
 * Everything else has no well-defined text: TeletexString (whose T.61 semantics no implementation agrees on),
 * GeneralString, GraphicString, VideotexString, non-string values, and invalid content. Such values are compared by
 * their exact encoding, so that two different encodings can never compare equal through a lossy decoding.
 */
internal fun Asn1Element.directoryStringText(): String? {
    val content = (this as? Asn1Primitive)?.content ?: return null
    return when (tag) {
        Asn1Element.Tag.STRING_UTF8 -> catchingUnwrapped { content.decodeToString(throwOnInvalidSequence = true) }.getOrNull()
        // Real certificates put characters like '*', '@' and '_' into PrintableString. ASCII decodes without loss, so
        // the character set of the four ASCII types is not enforced; bytes above 0x7F have no defined meaning there.
        Asn1Element.Tag.STRING_PRINTABLE,
        Asn1Element.Tag.STRING_IA5,
        Asn1Element.Tag.STRING_VISIBLE,
        Asn1Element.Tag.STRING_NUMERIC -> content.asciiIf { it.code < 0x80 }
        Asn1Element.Tag.STRING_BMP -> {
            if (content.size % 2 != 0) return null
            val chars = CharArray(content.size / 2) { i ->
                (((content[2 * i].toInt() and 0xFF) shl 8) or (content[2 * i + 1].toInt() and 0xFF)).toChar()
            }
            if (chars.any { it.isSurrogate() }) null else chars.concatToString()
        }
        Asn1Element.Tag.STRING_UNIVERSAL -> {
            if (content.size % 4 != 0) return null
            buildString {
                for (i in content.indices step 4) {
                    val cp = (0 until 4).fold(0L) { acc, k -> (acc shl 8) or (content[i + k].toLong() and 0xFF) }
                    when {
                        cp > 0x10FFFF || cp in 0xD800..0xDFFF -> return null
                        cp >= 0x10000 -> {
                            val v = (cp - 0x10000).toInt()
                            append((0xD800 + (v shr 10)).toChar())
                            append((0xDC00 + (v and 0x3FF)).toChar())
                        }
                        else -> append(cp.toInt().toChar())
                    }
                }
            }
        }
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
