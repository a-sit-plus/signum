package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.pki.X500AttributeTypeAndValue
import at.asitplus.awesn1.crypto.pki.X500RelativeDistinguishedName
import at.asitplus.awesn1.serialization.DER
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import kotlinx.serialization.decodeFromByteArray

private const val CN = "2.5.4.3"
private const val UNKNOWN = "1.2.3.4"
private const val L_A = "3008" + "0603550407" + "0c0161" // SEQUENCE { OID 2.5.4.7 (localityName), UTF8String "a" }
private const val L_B = "3008" + "0603550407" + "0c0162" // SEQUENCE { OID 2.5.4.7 (localityName), UTF8String "b" }

private class Value(val description: String, val oid: String, val tag: Asn1Element.Tag, val content: ByteArray) {
    val rdn get() = RelativeDistinguishedName(AttributeTypeAndValue.fromAsn1(X500AttributeTypeAndValue(ObjectIdentifier(oid), Asn1Primitive(tag, content))))
    override fun toString() = description
}

private fun utf8(text: String, oid: String = CN) = Value("UTF8 '$text'", oid, Asn1Element.Tag.STRING_UTF8, text.encodeToByteArray())
private fun printable(text: String, oid: String = CN) = Value("Printable '$text'", oid, Asn1Element.Tag.STRING_PRINTABLE, text.encodeToByteArray())
private fun bmp(text: String) = Value("BMP '$text'", CN, Asn1Element.Tag.STRING_BMP,
    ByteArray(text.length * 2) { i -> (text[i / 2].code shr (if (i % 2 == 0) 8 else 0)).toByte() })
private fun teletex(text: String) = Value("T61 '$text'", CN, Asn1Element.Tag.STRING_T61, text.encodeToByteArray())

private class MatchCase(val a: Value, val b: Value, val why: String)

private val matching = listOf(
    MatchCase(utf8("a  b"), utf8("a b"), "runs of spaces collapse"),
    MatchCase(utf8(" a "), utf8("a"), "leading and trailing spaces are insignificant"),
    MatchCase(utf8(""), utf8(" "), "an empty value matches a blank one"),
    MatchCase(utf8("a\tb"), utf8("a b"), "TAB is a space"),
    MatchCase(utf8("a b"), utf8("a b"), "NO-BREAK SPACE is a space"),
    MatchCase(utf8("a　b"), utf8("a b"), "IDEOGRAPHIC SPACE is a space"),
    MatchCase(utf8("ABC"), utf8("abc"), "ASCII case"),
    MatchCase(utf8("ÉCOLE"), utf8("école"), "Latin-1 case"),
    MatchCase(utf8("STRASSE"), utf8("straße"), "sharp s folds to ss"),
    MatchCase(utf8("ΣΑΣ"), utf8("σας"), "Greek final sigma"),
    MatchCase(utf8("K"), utf8("k"), "KELVIN SIGN"),
    MatchCase(utf8("Å"), utf8("Å"), "precomposed and decomposed"),
    MatchCase(utf8("ＡＢＣ"), utf8("ABC"), "fullwidth forms"),
    MatchCase(utf8("ﬁ"), utf8("fi"), "ligature"),
    MatchCase(utf8("Ⅸ"), utf8("IX"), "Roman numeral"),
    MatchCase(utf8("a­b"), utf8("ab"), "SOFT HYPHEN is removed"),
    MatchCase(utf8("a​b"), utf8("ab"), "ZERO WIDTH SPACE is removed"),
    MatchCase(utf8("a️"), utf8("a"), "variation selectors are removed"),
    MatchCase(utf8("ẞ"), utf8("ss"), "capital sharp s, added after Unicode 3.2"),
    MatchCase(printable("Ab"), utf8("ab"), "string types do not count"),
    MatchCase(bmp("Abc"), utf8("abc"), "BMPString text"),
    MatchCase(printable("A  BC", UNKNOWN), utf8("a bc", UNKNOWN), "attribute types no provider knows"),
)

private val notMatching = listOf(
    MatchCase(utf8("a b"), utf8("ab"), "a space between words counts"),
    MatchCase(utf8("abc"), utf8("abd"), "different text"),
    MatchCase(utf8("abc"), utf8("abc", UNKNOWN), "different attribute types"),
    MatchCase(teletex("ABC"), teletex("abc"), "TeletexString is compared exactly"),
    MatchCase(teletex("abc"), utf8("abc"), "TeletexString never matches text"),
    MatchCase(utf8("X"), utf8("x"), "private use makes a value Undefined"),
)

val NameMatchingTest by matrixSuite {

    "RDNs match under RFC 4518 caseIgnoreMatch" - {
        data("pair", matching, nameFn = { "${it.why}: ${it.a} matches ${it.b}" }) - { pair ->
            "are equal" { pair.a.rdn shouldBe pair.b.rdn }
            "have equal hashes" { pair.a.rdn.hashCode() shouldBe pair.b.rdn.hashCode() }
            "make equal names" { Name(listOf(pair.a.rdn)) shouldBe Name(listOf(pair.b.rdn)) }
        }
    }

    "RDNs that differ" - {
        data("pair", notMatching, nameFn = { "${it.why}: ${it.a} differs from ${it.b}" }) test { pair ->
            pair.a.rdn shouldNotBe pair.b.rdn
        }
    }

    "an Undefined value equals itself" {
        utf8("X").rdn shouldBe utf8("X").rdn
    }

    "attributes of a multi-valued RDN match in any order" {
        val cn = AttributeTypeAndValue.fromString("CN", "Alice")
        val o = AttributeTypeAndValue.fromString("O", "ACME")
        RelativeDistinguishedName(setOf(cn, o)) shouldBe RelativeDistinguishedName(setOf(AttributeTypeAndValue.fromString("O", "acme"), cn))
    }

    "names parsed from strings match the same name in DER" {
        val parsed = Name.fromString("CN=  Alice   Smith ,O=ACME")
        Name(listOf(printable("acme", "2.5.4.10").rdn, utf8("alice smith").rdn)) shouldBe parsed
    }

    "RDNs that repeat an attribute type are rejected" - {
        data("string", listOf("L=a+L=b", "L=a+L=a", "L=a+L=A"), nameFn = { "parsed from $it" }) test { rdn ->
            shouldThrow<Asn1Exception> { RelativeDistinguishedName.fromString(rdn) }
        }
        data("der", listOf("L=a+L=b" to "3114$L_A$L_B", "L=a+L=a" to "3114$L_A$L_A"), nameFn = { "decoded from ${it.first}" }) test { (_, hex) ->
            val awesn1 = DER.decodeFromByteArray<X500RelativeDistinguishedName>(hex.hexToByteArray())
            shouldThrow<Asn1Exception> { RelativeDistinguishedName.fromAsn1(awesn1) }
        }
    }
}
