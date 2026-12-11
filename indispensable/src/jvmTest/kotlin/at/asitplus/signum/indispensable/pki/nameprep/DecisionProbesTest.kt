package at.asitplus.signum.indispensable.pki.nameprep

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.BERTags
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import java.io.File

/**
 * BoringSSL's `VerifyNameMatch` (`pki/verify_name_match.cc` at df4897da), ported for comparison.
 * Structure comes from the reference parse; the value rules follow the C++ code.
 */
internal object BoringSslPort : NameImpl("boringssl") {
    override fun parse(der: ByteArray) = ReferenceName.parse(der)
    override fun parseString(dn: String) = error("not ported")

    private val normalizable = setOf(StringType.PRINTABLE, StringType.UTF8, StringType.IA5, StringType.UNIVERSAL, StringType.BMP)

    /** `NormalizeDirectoryString`: trim and collapse U+0020, fold ASCII A-Z. Charset violations fail (`null`). */
    private fun normalize(a: ReferenceAttribute): String? {
        val text = a.text ?: return null
        val collapsed = text.trimStart(' ').replace(Regex(" +"), " ").trimEnd(' ')
        return collapsed.map { if (it in 'A'..'Z') it + ('a' - 'A') else it }.joinToString("")
    }

    private fun valueMatch(a: ReferenceAttribute, b: ReferenceAttribute): Boolean {
        if (a.type in normalizable && b.type in normalizable) {
            val na = normalize(a) ?: return false
            val nb = normalize(b) ?: return false
            return na == nb
        }
        if (a.value.tag != b.value.tag) return false
        return a.value.derEncoded.contentEquals(b.value.derEncoded)
    }

    override fun matches(a: Any, b: Any): Boolean {
        a as ReferenceName; b as ReferenceName
        if (a.rdns.size != b.rdns.size) return false
        return a.rdns.zip(b.rdns).all { (ra, rb) ->
            if (ra.size != rb.size) return@all false
            val remaining = rb.toMutableList()
            ra.all { x ->
                val i = remaining.indexOfFirst { y -> x.oid == y.oid && valueMatch(x, y) }
                if (i < 0) false else { remaining.removeAt(i); true }
            }
        }
    }
}

private class Probe(val question: String, val case: String, val a: ByteArray, val b: ByteArray)

private fun text(oid: String, type: StringType, value: String) = ReferenceAttribute(oid, type, value, type.primitive(type.encode(value)!!))
private fun raw(oid: String, tag: UByte, content: ByteArray): ReferenceAttribute {
    val element: Asn1Element = Asn1Primitive(tag, content)
    val type = StringType.of(element)
    return ReferenceAttribute(oid, type, type?.decode(content), element)
}
private fun name(vararg rdns: List<ReferenceAttribute>, sorted: Boolean = true) = ReferenceName(rdns.toList()).encode(sorted)
private fun one(attribute: ReferenceAttribute) = name(listOf(attribute))

private const val CN = "2.5.4.3"
private const val L = "2.5.4.7"
private const val EMAIL = "1.2.840.113549.1.9.1"
private const val SERIAL = "2.5.4.5"
private const val UNKNOWN = "1.2.3.4"

private fun cn(value: String, type: StringType = StringType.UTF8) = one(text(CN, type, value))

private val probes = listOf(
    Probe("D1 whitespace", "'a  b' vs 'a b'", cn("a  b"), cn("a b")),
    Probe("D1 whitespace", "' a ' vs 'a'", cn(" a "), cn("a")),
    Probe("D1 whitespace", "'a<TAB>b' vs 'a b'", cn("a\tb"), cn("a b")),
    Probe("D1 whitespace", "'a<NBSP>b' vs 'a b'", cn("a b"), cn("a b")),
    Probe("D1 whitespace", "'a<IDEOGRAPHIC SPACE>b' vs 'a b'", cn("a　b"), cn("a b")),

    Probe("D2 case folding", "'ABC' vs 'abc'", cn("ABC"), cn("abc")),
    Probe("D2 case folding", "'ÉCOLE' vs 'école'", cn("ÉCOLE"), cn("école")),
    Probe("D2 case folding", "'STRASSE' vs 'straße'", cn("STRASSE"), cn("straße")),
    Probe("D2 case folding", "'ΣΑΣ' vs 'σας' (final sigma)", cn("ΣΑΣ"), cn("σας")),
    Probe("D2 case folding", "'İ' vs 'i̇' (Turkic dotted I)", cn("İ"), cn("i̇")),
    Probe("D2 case folding", "KELVIN SIGN vs 'k'", cn("K"), cn("k")),

    Probe("D3 normalization", "'Å' precomposed vs A + COMBINING RING", cn("Å"), cn("Å")),
    Probe("D3 normalization", "fullwidth 'ＡＢＣ' vs 'ABC'", cn("ＡＢＣ"), cn("ABC")),
    Probe("D3 normalization", "'ﬁ' ligature vs 'fi'", cn("ﬁ"), cn("fi")),
    Probe("D3 normalization", "'Ⅸ' vs 'IX'", cn("Ⅸ"), cn("IX")),

    Probe("D4 RFC 4518 mapping", "SOFT HYPHEN 'a­b' vs 'ab'", cn("a­b"), cn("ab")),
    Probe("D4 RFC 4518 mapping", "ZERO WIDTH SPACE 'a​b' vs 'ab'", cn("a​b"), cn("ab")),
    Probe("D4 RFC 4518 mapping", "VARIATION SELECTOR-16 'a️' vs 'a'", cn("a️"), cn("a")),

    Probe("D5 Unicode 3.2 repertoire", "'😀A' vs '😀a' (emoji unassigned in 3.2)", cn("😀A"), cn("😀a")),
    Probe("D5 Unicode 3.2 repertoire", "'ẞ' (U+1E9E, Unicode 5.1) vs 'ss'", cn("ẞ"), cn("ss")),
    Probe("D5 Unicode 3.2 repertoire", "private use 'X' vs 'x'", cn("X"), cn("x")),
    Probe("D5 Unicode 3.2 repertoire", "'a�' vs itself", cn("a�"), cn("a�")),

    Probe("D6 string types", "PrintableString 'Ab' vs UTF8String 'ab'", cn("Ab", StringType.PRINTABLE), cn("ab")),
    Probe("D6 string types", "UTF8String vs BMPString 'abc'", cn("abc"), cn("abc", StringType.BMP)),
    Probe("D6 string types", "UTF8String vs UniversalString 'abc'", cn("abc"), cn("abc", StringType.UNIVERSAL)),
    Probe("D6 string types", "UTF8String vs IA5String 'abc' (CN)", cn("abc"), cn("abc", StringType.IA5)),
    Probe("D6 string types", "UTF8String vs VisibleString 'abc'", cn("abc"), cn("abc", StringType.VISIBLE)),

    Probe("D7 TeletexString", "T61 'ABC' vs UTF8 'ABC'", cn("ABC", StringType.TELETEX), cn("ABC")),
    Probe("D7 TeletexString", "T61 'ABC' vs T61 'abc'", cn("ABC", StringType.TELETEX), cn("abc", StringType.TELETEX)),
    Probe("D7 TeletexString", "T61 0xE9 vs UTF8 'é'", one(raw(CN, BERTags.T61_STRING, byteArrayOf(0xE9.toByte()))), cn("é")),

    Probe("D8 invalid content", "PrintableString 'a@b' vs itself", one(raw(CN, BERTags.PRINTABLE_STRING, "a@b".toByteArray())), one(raw(CN, BERTags.PRINTABLE_STRING, "a@b".toByteArray()))),
    Probe("D8 invalid content", "PrintableString 'a@b' vs UTF8String 'a@b'", one(raw(CN, BERTags.PRINTABLE_STRING, "a@b".toByteArray())), cn("a@b")),
    Probe("D8 invalid content", "IA5String 0x80 vs itself", one(raw(CN, BERTags.IA5_STRING, byteArrayOf(0x80.toByte()))), one(raw(CN, BERTags.IA5_STRING, byteArrayOf(0x80.toByte())))),
    Probe("D8 invalid content", "IA5String 0x80 vs IA5String 0x81", one(raw(CN, BERTags.IA5_STRING, byteArrayOf(0x80.toByte()))), one(raw(CN, BERTags.IA5_STRING, byteArrayOf(0x81.toByte())))),
    Probe("D8 invalid content", "broken UTF-8 C3 vs itself", one(raw(CN, BERTags.UTF8_STRING, byteArrayOf(0xC3.toByte()))), one(raw(CN, BERTags.UTF8_STRING, byteArrayOf(0xC3.toByte())))),
    Probe("D8 invalid content", "broken UTF-8 C3 vs broken UTF-8 C4", one(raw(CN, BERTags.UTF8_STRING, byteArrayOf(0xC3.toByte()))), one(raw(CN, BERTags.UTF8_STRING, byteArrayOf(0xC4.toByte())))),

    Probe("D9 attribute types", "unknown OID PrintableString 'ABC' vs 'abc'", one(text(UNKNOWN, StringType.PRINTABLE, "ABC")), one(text(UNKNOWN, StringType.PRINTABLE, "abc"))),
    Probe("D9 attribute types", "unknown OID 'a  b' vs 'a b'", one(text(UNKNOWN, StringType.UTF8, "a  b")), one(text(UNKNOWN, StringType.UTF8, "a b"))),
    Probe("D9 attribute types", "DC 'Example' vs 'example'", one(text(Oids.DOMAIN_COMPONENT, StringType.IA5, "Example")), one(text(Oids.DOMAIN_COMPONENT, StringType.IA5, "example"))),
    Probe("D9 attribute types", "DC ' example' vs 'example'", one(text(Oids.DOMAIN_COMPONENT, StringType.IA5, " example")), one(text(Oids.DOMAIN_COMPONENT, StringType.IA5, "example"))),
    Probe("D9 attribute types", "emailAddress 'A@B.C' vs 'a@b.c'", one(text(EMAIL, StringType.IA5, "A@B.C")), one(text(EMAIL, StringType.IA5, "a@b.c"))),
    Probe("D9 attribute types", "telephoneNumber '+43 1-234' vs '+431234'", one(text(Oids.TELEPHONE_NUMBER, StringType.PRINTABLE, "+43 1-234")), one(text(Oids.TELEPHONE_NUMBER, StringType.PRINTABLE, "+431234"))),
    Probe("D9 attribute types", "serialNumber 'AB 1' vs 'ab 1'", one(text(SERIAL, StringType.PRINTABLE, "AB 1")), one(text(SERIAL, StringType.PRINTABLE, "ab 1"))),
    Probe("D9 attribute types", "non-string value INTEGER 5 vs itself", one(raw(CN, BERTags.INTEGER, byteArrayOf(5))), one(raw(CN, BERTags.INTEGER, byteArrayOf(5)))),

    Probe("D10 RDN structure", "L=a+L=b vs itself (repeated type)", name(listOf(text(L, StringType.UTF8, "a"), text(L, StringType.UTF8, "b"))), name(listOf(text(L, StringType.UTF8, "a"), text(L, StringType.UTF8, "b")))),
    Probe("D10 RDN structure", "L=a+L=a vs L=a (identical duplicate)", name(listOf(text(L, StringType.UTF8, "a"), text(L, StringType.UTF8, "a"))), name(listOf(text(L, StringType.UTF8, "a")))),
    Probe("D10 RDN structure", "L=a+L=A vs L=a+L=a (duplicates after folding)", name(listOf(text(L, StringType.UTF8, "a"), text(L, StringType.UTF8, "A"))), name(listOf(text(L, StringType.UTF8, "a"), text(L, StringType.UTF8, "a")))),
    Probe("D10 RDN structure", "CN=a+O=b unsorted SET vs DER order", name(listOf(text("2.5.4.10", StringType.UTF8, "b"), text(CN, StringType.UTF8, "a")), sorted = false), name(listOf(text(CN, StringType.UTF8, "a"), text("2.5.4.10", StringType.UTF8, "b")))),
    Probe("D10 RDN structure", "empty Name vs empty Name", name(), name()),
    Probe("D10 RDN structure", "CN='' vs CN=' '", cn(""), cn(" ")),
)

private val implementations = listOf(NameImpl.Reference, NameImpl.Signum, NameImpl.BouncyCastle, NameImpl.Jca, BoringSslPort)

private fun outcome(impl: NameImpl, probe: Probe): String {
    val a = impl.tryParse(probe.a).getOrElse { return "rejects" }
    val b = impl.tryParse(probe.b).getOrElse { return "rejects" }
    return if (impl.matches(a, b)) "match" else "no match"
}

private val probeResults = mutableMapOf<Probe, Map<String, String>>()

val DecisionProbesTest by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {

    "decision probes (report only)" - {
        data("probe", probes, nameFn = { "${it.question}: ${it.case}" }) test { probe ->
            probeResults[probe] = implementations.associate { it.id to outcome(it, probe) }
        }
    }

    "the BoringSSL port reproduces BoringSSL's unit test expectations on its vectors" {
        // Spot checks taken from verify_name_match_unittest.cc.
        val v = Corpora.boringSslVectors
        if (v.isNotEmpty()) {
            fun m(a: String, b: String) = BoringSslPort.matches(BoringSslPort.parse(v.getValue(a).der), BoringSslPort.parse(v.getValue(b).der))
            m("ascii-UTF8-unmangled", "ascii-UTF8-case_swap") shouldBe true
            m("ascii-T61STRING-unmangled", "ascii-T61STRING-case_swap") shouldBe false
            m("ascii-PRINTABLESTRING-unmangled", "ascii-BMPSTRING-unmangled") shouldBe true
            m("ascii-mixed-rdn_dupetype_sorting_1", "ascii-mixed-rdn_dupetype_sorting_2") shouldBe true
            m("ascii-UTF8-unmangled", "ascii-UTF8-unmangled-extra_attr") shouldBe false
        }
    }

    "the decision matrix is written" {
        val ids = implementations.map { it.id }
        val markdown = buildString {
            appendLine("| Question | Case | " + ids.joinToString(" | ") + " |")
            appendLine("|---|---|" + ids.joinToString("") { ":---:|" })
            for (probe in probes) {
                val r = probeResults[probe] ?: continue
                appendLine("| ${probe.question} | ${probe.case.replace("|", "\\|")} | " + ids.joinToString(" | ") { id ->
                    val value = r.getValue(id)
                    if (id != "reference" && value != r.getValue("reference")) "**$value**" else value
                } + " |")
            }
        }
        val dir = File(System.getProperty("signum.nameReport") ?: "build/reports/nameMatching").apply { mkdirs() }
        File(dir, "decisions.md").writeText(markdown)
        println(markdown)
    }
}

/** RFC 4518 steps 2 to 4 with today's Unicode tables: the RFC's own map lists, current full case folding, current NFKC. */
private fun currentUnicodePrep(cp: Int, foldCase: Boolean): List<Int>? {
    val mapped = when (cp) {
        in Rfc4518.mapToNothing -> ""
        in Rfc4518.mapToSpace -> " "
        else -> listOf(cp).codePointString()
    }
    fun fold(s: String) = if (foldCase) com.ibm.icu.lang.UCharacter.foldCase(s, com.ibm.icu.lang.UCharacter.FOLD_CASE_DEFAULT) else s
    fun nfkc(s: String) = java.text.Normalizer.normalize(s, java.text.Normalizer.Form.NFKC)
    // RFC 3454 B.2 is case folding closed under NFKC; folding twice around NFKC is today's equivalent (NFKC_Casefold).
    val result = nfkc(fold(nfkc(fold(mapped)))).codePointList()
    return result.takeIf { it.none(Rfc4518::isProhibited) }
}

val UnicodeVersionProbe by matrixSuite {
    "Unicode 3.2 and current Unicode tables on the 3.2 repertoire (report only)" - {
        data("mode", listOf(true, false), nameFn = { if (it) "case-ignore" else "case-exact" }) test { foldCase ->
            val differences = (0..0x10FFFF).asSequence()
                .filter { it !in 0xD800..0xDFFF && Unicode32.generalCategory(it) != null }
                .mapNotNull { cp ->
                    val strict = Rfc4518.mapNormalizeProhibit(listOf(cp).codePointString(), foldCase)
                    val current = currentUnicodePrep(cp, foldCase)
                    if (strict == current) null
                    else "U+%04X %s: 3.2 %s, current %s".format(cp, Unicode32.generalCategory(cp),
                        strict?.joinToString(" ") { "%04X".format(it) } ?: "prohibited",
                        current?.joinToString(" ") { "%04X".format(it) } ?: "prohibited")
                }.toList()
            val dir = File(System.getProperty("signum.nameReport") ?: "build/reports/nameMatching").apply { mkdirs() }
            File(dir, "unicode-${if (foldCase) "case-ignore" else "case-exact"}.txt").writeText(
                "ICU ${com.ibm.icu.util.VersionInfo.ICU_VERSION}, Unicode ${com.ibm.icu.lang.UCharacter.getUnicodeVersion()}, JDK ${Runtime.version()}\n" +
                    "${differences.size} differences\n" + differences.joinToString("\n"))
        }
    }
}
