@file:OptIn(at.asitplus.signum.SignumInternals::class)

package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.pki.X500AttributeTypeAndValue
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.property.Arb
import io.kotest.property.arbitrary.element
import io.kotest.property.arbitrary.list
import io.kotest.property.arbitrary.map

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

/** A name with one UTF8String common name, built from DER so that no string parsing is involved. */
private fun commonName(text: String) = Name(listOf(RelativeDistinguishedName(
    AttributeTypeAndValue.fromAsn1(X500AttributeTypeAndValue(ObjectIdentifier("2.5.4.3"), Asn1Primitive(Asn1Element.Tag.STRING_UTF8, text.encodeToByteArray())))
)))

/** The text of a name's single attribute after a round trip through its RFC 4514 string form. */
private fun Name.textAfterStringRoundTrip(): String =
    Name.fromString(toString()).relativeDistinguishedNames.single().attrsAndValues.single()
        .shouldBeInstanceOf<TextAttributeTypeAndValue>().text

/** Characters the string form treats specially, space characters, controls and non-ASCII text. */
private val stringFormAlphabet: List<String> =
    ",+\"\\<>;=# \t\n\u0000\u001D\u007F\u0085\u00A0\u2028\u3000\u00AD\u00E9\u6771ab0".map(Char::toString) + "\uD83D\uDE00"

/** Code units in hex, for test names. */
private fun String.hexUnits() = map { it.code.toString(16).uppercase().padStart(4, '0') }.joinToString(" ")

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

    "Only SPACE is trimmed from a value" - {
        data("value", listOf("\u00A0#41", "\t#41", "\u3000#41"), nameFn = { it.hexUnits() }) - { value ->
            val text = Name.fromString("CN=$value").relativeDistinguishedNames.single().attrsAndValues.single()
                .shouldBeInstanceOf<TextAttributeTypeAndValue>().text

            "another space character before '#' starts a string, not a hexstring" { text shouldBe value }
        }

        "SPACE before '#' is trimmed, and the hexstring decodes" {
            Name.fromString("CN= #0c0141") shouldBe Name.fromString("CN=A")
        }
    }

    "The RFC 4514 string form keeps every character of a value" - {
        data(
            "value",
            listOf("a\tb", "scU\u001D\t", "a  b", "a\u00A0", "\u00A0#41", "#41", "a,b+c;d", "\"q\"", "x\\41", "\u0000", "\u3000a\u3000"),
            nameFn = { it.hexUnits() },
        ) test { value ->
            commonName(value).textAfterStringRoundTrip() shouldBe value
        }

        "except leading and trailing SPACEs, which are insignificant" {
            commonName("  a b  ").textAfterStringRoundTrip() shouldBe "a b"
        }

        property(
            "for any value",
            Arb.list(Arb.element(stringFormAlphabet), 0..12).map { it.joinToString("") },
            iterations = 2000,
            nameFn = { i, v -> "$i: ${v.hexUnits()}" },
        ) test { value ->
            commonName(value).textAfterStringRoundTrip() shouldBe value.trim(' ')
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
                AttributeTypeAndValue.fromString(RelativeDistinguishedName(attribute).toString()) shouldBe attribute
            }
        }

        "different invalid UTF-8 encodings are not equal" {
            val c3 = ValueCase("C3", Asn1Element.Tag.STRING_UTF8, bytes(0xC3)).source
            val c4 = ValueCase("C4", Asn1Element.Tag.STRING_UTF8, bytes(0xC4)).source
            AttributeTypeAndValue.fromAsn1(c3) shouldNotBe AttributeTypeAndValue.fromAsn1(c4)
        }

        "TeletexString is written as a hexstring" {
            RelativeDistinguishedName(AttributeTypeAndValue.fromAsn1(opaqueValues.first().source)).toString() shouldBe "CN=#1403414243"
        }
    }

    "Values that decode without loss are text" - {
        data("value", textValues, nameFn = { it.description }) test { case ->
            val source = X500AttributeTypeAndValue(AttributeTypeAndValue.OID.commonName, Asn1Primitive(case.tag, case.content))
            AttributeTypeAndValue.fromAsn1(source).shouldBeInstanceOf<TextAttributeTypeAndValue>().text shouldBe case.text
        }
    }
}
