@file:OptIn(at.asitplus.signum.SignumInternals::class)

package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.crypto.pki.X500AttributeTypeAndValue
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf

private class HexEscapeCase(val escaped: String, val text: String)

private val hexEscapes = listOf(
    HexEscapeCase("""\C3\84rger""", "Ärger"),
    HexEscapeCase("""\22quoted\22""", "\"quoted\""),
    HexEscapeCase("""a\2Cb""", "a,b"),
    HexEscapeCase("""\E6\9D\B1\E4\BA\AC""", "東京"),
    HexEscapeCase("""\F0\9F\98\80""", "😀"),
    HexEscapeCase("""\4a\4B""", "JK"),
    HexEscapeCase("""\Equals""", "Equals"),
)

private class ValueCase(val description: String, val tag: Asn1Element.Tag, val content: ByteArray) {
    val source get() = X500AttributeTypeAndValue(AttributeTypeAndValue.OID.commonName, Asn1Primitive(tag, content))
}

private fun bytes(vararg values: Int) = ByteArray(values.size) { values[it].toByte() }

private val opaqueValues = listOf(
    ValueCase("TeletexString", Asn1Element.Tag.STRING_T61, "ABC".encodeToByteArray()),
    ValueCase("truncated UTF-8", Asn1Element.Tag.STRING_UTF8, bytes(0x61, 0xC3)),
    ValueCase("UTF-8 surrogate", Asn1Element.Tag.STRING_UTF8, bytes(0xED, 0xA0, 0x80)),
    ValueCase("IA5String byte above 0x7F", Asn1Element.Tag.STRING_IA5, bytes(0x61, 0x80)),
    ValueCase("PrintableString byte above 0x7F", Asn1Element.Tag.STRING_PRINTABLE, bytes(0xE9)),
    ValueCase("BMPString of odd length", Asn1Element.Tag.STRING_BMP, bytes(0x00, 0x61, 0x00)),
    ValueCase("BMPString surrogate", Asn1Element.Tag.STRING_BMP, bytes(0xD8, 0x00)),
    ValueCase("UniversalString above U+10FFFF", Asn1Element.Tag.STRING_UNIVERSAL, bytes(0x00, 0x11, 0x00, 0x00)),
    ValueCase("UniversalString of partial length", Asn1Element.Tag.STRING_UNIVERSAL, bytes(0x00, 0x00, 0x61)),
)

private class TextCase(val description: String, val tag: Asn1Element.Tag, val content: ByteArray, val text: String)

private val textValues = listOf(
    TextCase("PrintableString with a wildcard", Asn1Element.Tag.STRING_PRINTABLE, "*.example.com".encodeToByteArray(), "*.example.com"),
    TextCase("PrintableString with '@' and '_'", Asn1Element.Tag.STRING_PRINTABLE, "a@b_c".encodeToByteArray(), "a@b_c"),
    TextCase("BMPString", Asn1Element.Tag.STRING_BMP, bytes(0x00, 0xC4, 0x67, 0x71), "Ä東"),
    TextCase("UniversalString beyond the BMP", Asn1Element.Tag.STRING_UNIVERSAL, bytes(0x00, 0x01, 0xF6, 0x00), "😀"),
    TextCase("UTF8String", Asn1Element.Tag.STRING_UTF8, "Straße".encodeToByteArray(), "Straße"),
)

val NameValueDecodingTest by matrixSuite {

    "Hex-pair escapes" - {
        data("escape", hexEscapes, nameFn = { it.escaped }) test { case ->
            AttributeTypeAndValue.fromString("CN", case.escaped)
                .shouldBeInstanceOf<TextAttributeTypeAndValue>().text shouldBe case.text
        }

        "a hex-escaped comma does not separate RDNs" {
            Name.fromString("""CN=a\2Cb,O=x""").relativeDistinguishedNames.size shouldBe 2
        }

        "an escaped byte sequence that is not UTF-8 is rejected" {
            shouldThrow<UnsupportedCryptoException> { AttributeTypeAndValue.fromString("CN", """\C3\28""") }
        }
    }

    "Legacy OID prefixes" - {
        data("key", listOf("OID.2.5.4.3", "oid.2.5.4.3", "Oid.2.5.4.3", " OID.2.5.4.3 "), nameFn = { "'$it'" }) test { key ->
            AttributeTypeAndValue.fromString(key, "Alice") shouldBe AttributeTypeAndValue.fromString("CN", "Alice")
        }

        "an OID prefix before an alias is not an OID" {
            shouldThrow<UnsupportedCryptoException> { AttributeTypeAndValue.fromString("OID.CN", "Alice") }
        }
    }

    "Values without well-defined text stay opaque" - {
        data("value", opaqueValues, nameFn = { it.description }) - { case ->
            "decode as unknown" {
                AttributeTypeAndValue.fromAsn1(case.source).shouldBeInstanceOf<AttributeTypeAndValue.Unknown>()
            }
            "re-encode unchanged" {
                AttributeTypeAndValue.fromAsn1(case.source).asn1.toRepresentation() shouldBe case.source
            }
            "equal themselves" {
                AttributeTypeAndValue.fromAsn1(case.source) shouldBe AttributeTypeAndValue.fromAsn1(case.source)
            }
            "round-trip through their hexstring" {
                val attribute = AttributeTypeAndValue.fromAsn1(case.source)
                AttributeTypeAndValue.fromString(attribute.toRfc2253String()) shouldBe attribute
            }
        }

        "different invalid UTF-8 encodings are not equal" {
            val c3 = ValueCase("C3", Asn1Element.Tag.STRING_UTF8, bytes(0xC3)).source
            val c4 = ValueCase("C4", Asn1Element.Tag.STRING_UTF8, bytes(0xC4)).source
            AttributeTypeAndValue.fromAsn1(c3) shouldNotBe AttributeTypeAndValue.fromAsn1(c4)
        }

        "TeletexString is written as a hexstring" {
            AttributeTypeAndValue.fromAsn1(opaqueValues.first().source).toRfc2253String() shouldBe "CN=#1403414243"
        }
    }

    "Values that decode without loss are text" - {
        data("value", textValues, nameFn = { it.description }) test { case ->
            val source = X500AttributeTypeAndValue(AttributeTypeAndValue.OID.commonName, Asn1Primitive(case.tag, case.content))
            AttributeTypeAndValue.fromAsn1(source).shouldBeInstanceOf<TextAttributeTypeAndValue>().text shouldBe case.text
        }
    }
}
