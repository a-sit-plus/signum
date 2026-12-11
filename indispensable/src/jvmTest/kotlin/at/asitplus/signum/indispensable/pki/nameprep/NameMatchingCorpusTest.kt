package at.asitplus.signum.indispensable.pki.nameprep

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.TextAttributeTypeAndValue
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.ints.shouldBeGreaterThan
import io.kotest.matchers.shouldBe
import io.kotest.property.Arb
import io.kotest.property.arbitrary.arbitrary
import kotlin.random.Random

/*
 * Differential tests of Signum's Name against the oracle (Oracle.kt), seeded from third-party corpora (Corpora.kt):
 * BoringSSL's name vectors and verify_name_match fuzzer pairs, and the names of BoringSSL's and OpenSSL's certificate
 * corpora, plus mutations of them. Names on which a documented decision lets Signum differ (OracleName.deviation)
 * are left out of the comparison; the decisions themselves are pinned by tests of their own.
 */

private val vectors = Corpora.boringSslVectors
private val fuzzerPairs = listOf("verify_name_match_fuzzer", "verify_name_match_verifynameinsubtree_fuzzer")
    .flatMap(Corpora::boringSslPairs)
private val seeds: List<NameSample> =
    (vectors.values + Corpora.boringSslNormalizeInputs + Corpora.certificateNames + fuzzerPairs.flatMap { it.toList() })
        .distinctBy { it.der.hex() }

private fun signumOrNull(der: ByteArray): Name? = catchingUnwrapped { Name.fromAsn1(der) }.getOrNull()

/**
 * Every attribute of a name, exactly: the text of a text attribute (without leading and trailing SPACEs, which are
 * insignificant), the DER of any other.
 */
private fun Name.attributesExactly(): List<List<String>> = relativeDistinguishedNames.map { rdn ->
    rdn.attrsAndValues.map { a ->
        if (a is TextAttributeTypeAndValue) "${a.oid}=${a.text.trim(' ').codePointList().hex()}" else "${a.oid}#${a.asn1.toDer().hex()}"
    }.sorted()
}

/** Signum's verdicts on pairs of names, compared with the oracle's. */
private class Verdicts(pairs: Iterable<Pair<ByteArray, ByteArray>>) {
    var compared = 0
        private set
    val disagreements = mutableListOf<String>()

    init {
        for ((a, b) in pairs) {
            val oa = OracleName.parseOrNull(a) ?: continue
            val ob = OracleName.parseOrNull(b) ?: continue
            if (oa.deviation != null || ob.deviation != null) continue
            compared++
            val sa = signumOrNull(a)
            val sb = signumOrNull(b)
            val problem = when {
                sa == null || sb == null -> "rejected"
                (sa == sb) != (sb == sa) -> "asymmetric"
                sa == sb && sa.hashCode() != sb.hashCode() -> "equal, but different hashes"
                (sa == sb) != (oa == ob) -> if (sa == sb) "false match" else "missed match"
                else -> null
            }
            if (problem != null) disagreements += "$problem: $oa  vs  $ob"
        }
    }
}

val NameMatchingCorpusTest by matrixSuite {

    "the oracle" - {
        "meets BoringSSL's expectations, except for TeletexString and domainComponent" {
            boringSslExpectations(vectors.keys)
                // RFC 4518 leaves TeletexString a local matter: we read it as Latin-1, BoringSSL compares bytes.
                // RFC 5280 Section 7.3 makes domainComponent an exact case-insensitive match: BoringSSL folds its spaces.
                .filterNot { (a, b, _) -> "T61" in a + b || "dupetype" in a }
                .mapNotNull { (a, b, expected) ->
                    val actual = OracleName.parse(vectors.getValue(a).der) == OracleName.parse(vectors.getValue(b).der)
                    "$a vs $b: expected $expected, got $actual".takeIf { actual != expected }
                }.shouldBeEmpty()
        }

        "rejects BoringSSL's invalid vectors" {
            vectors.filterKeys { it.startsWith("invalid-") }.filterValues { OracleName.parseOrNull(it.der) != null }.keys.shouldBeEmpty()
        }
    }

    "corpus names" - {
        "that the oracle accepts are accepted by Signum, unless they repeat an attribute type" {
            seeds.filter { sample ->
                val oracle = OracleName.parseOrNull(sample.der)
                oracle != null && oracle.deviation != "repeated attribute type (D10)" && signumOrNull(sample.der) == null
            }.map { "$it: ${OracleName.parse(it.der)}" }.shouldBeEmpty()
        }

        "that the oracle rejects are rejected by Signum" {
            seeds.filter { OracleName.parseOrNull(it.der) == null && signumOrNull(it.der) != null }.map { it.toString() }.shouldBeEmpty()
        }

        "that repeat an attribute type are rejected by Signum" {
            val repeating = seeds.filter { OracleName.parseOrNull(it.der)?.deviation == "repeated attribute type (D10)" }
            repeating.filter { signumOrNull(it.der) != null }.map { it.toString() }.shouldBeEmpty()
            repeating.size shouldBeGreaterThan 0
        }

        "and their mutations keep every attribute through Signum's RFC 4514 string form" {
            val names = seeds.map { it.der } + seeds.flatMap { sample ->
                val oracle = OracleName.parseOrNull(sample.der) ?: return@flatMap emptyList()
                Mutation.entries.mapNotNull { it.apply(oracle) }
            }
            names.mapNotNull { der ->
                val name = signumOrNull(der) ?: return@mapNotNull null
                val string = name.toRfc4514String()
                val reparsed = catchingUnwrapped { Name.fromString(string) }.getOrElse { return@mapNotNull "$string: ${it.message}" }
                "$string -> ${reparsed.toRfc4514String()}".takeIf { reparsed.attributesExactly() != name.attributesExactly() }
            }.take(20).shouldBeEmpty()
        }

        "re-encode unchanged" {
            seeds.mapNotNull { sample ->
                val reencoded = signumOrNull(sample.der)?.asn1?.toDer() ?: return@mapNotNull null
                "$sample: ${sample.der.hex()} -> ${reencoded.hex()}".takeIf { !reencoded.contentEquals(sample.der) }
            }.shouldBeEmpty()
        }
    }

    "Signum matches like the oracle" - {
        "on all pairs of BoringSSL's name vectors" {
            val all = vectors.values.map { it.der }
            val verdicts = Verdicts(all.flatMap { a -> all.map { b -> a to b } })
            verdicts.disagreements.take(20).shouldBeEmpty()
            verdicts.compared shouldBeGreaterThan 0
        }

        "on BoringSSL's fuzzer pairs" {
            val verdicts = Verdicts(fuzzerPairs.map { (a, b) -> a.der to b.der })
            verdicts.disagreements.shouldBeEmpty()
            verdicts.compared shouldBeGreaterThan 0
        }

        "on corpus names" - {
            data("mutated by", Mutation.entries, nameFn = { it.description }) test { mutation ->
                val verdicts = Verdicts(seeds.mapNotNull { sample ->
                    val mutated = OracleName.parseOrNull(sample.der)?.let(mutation::apply) ?: return@mapNotNull null
                    sample.der to mutated
                })
                verdicts.disagreements.take(20).shouldBeEmpty()
                verdicts.compared shouldBeGreaterThan 0
            }
        }
    }

    property(
        "Signum parses generated RFC 4514 strings into the name they denote",
        generatedDns,
        iterations = 3000,
        nameFn = { index, value -> "$index: ${value.text.take(60)}" },
    ) test { dn ->
        OracleName.parse(Name.fromString(dn.text).asn1.toDer()) shouldBe dn.intended
    }
}

/** Pairs of BoringSSL name vectors and whether `verify_name_match_unittest.cc` expects them to match. */
private fun boringSslExpectations(vectors: Set<String>): List<Triple<String, String, Boolean>> = buildList {
    val types = listOf("PRINTABLESTRING", "T61STRING", "UTF8", "BMPSTRING", "UNIVERSALSTRING")
    val mangles = listOf("unmangled", "case_swap", "extra_whitespace")
    fun add(a: String, b: String, match: Boolean) { if (a in vectors && b in vectors) add(Triple(a, b, match)) }
    for (t in types) {
        for (m in mangles) {
            for (suffix in listOf("", "-extra_attr", "-extra_rdn", "-dupe_attr")) add("ascii-$t-$m$suffix", "ascii-$t-$m$suffix", true)
            add("ascii-$t-$m", "ascii-$t-$m-extra_attr", false)
            add("ascii-$t-$m", "ascii-$t-$m-extra_rdn", false)
            add("ascii-$t-$m-dupe_attr", "ascii-$t-$m-extra_attr", false)
        }
        add("ascii-$t-unmangled", "ascii-$t-case_swap", t != "T61STRING")
        add("ascii-$t-unmangled", "ascii-$t-extra_whitespace", t != "T61STRING")
        for (u in types) add("ascii-$t-unmangled", "ascii-$u-unmangled", t == u || (t != "T61STRING" && u != "T61STRING"))
    }
    for (t in listOf("UTF8", "BMPSTRING", "UNIVERSALSTRING")) for (u in listOf("UTF8", "BMPSTRING", "UNIVERSALSTRING"))
        add("unicode_bmp-$t-unmangled", "unicode_bmp-$u-unmangled", true)
    for (t in listOf("UTF8", "UNIVERSALSTRING")) for (u in listOf("UTF8", "UNIVERSALSTRING"))
        add("unicode_supplementary-$t-unmangled", "unicode_supplementary-$u-unmangled", true)
    add("ascii-PRINTABLESTRING-rdn_sorting_1", "ascii-PRINTABLESTRING-rdn_sorting_2", true)
    add("ascii-mixed-rdn_dupetype_sorting_1", "ascii-mixed-rdn_dupetype_sorting_2", true)
}

/** A generated RFC 4514 string and the name it is meant to denote. */
internal class GeneratedDn(val text: String, val intended: OracleName) {
    override fun toString() = text
}

private class AttributeSpec(val key: String, val oid: String, val type: StringType, val alphabet: String)

private const val ASCII_TEXT = "abcXYZ019 .-'(),+\"\\<>;=#"
private val UNICODE_TEXT = ASCII_TEXT + "éß東ÅⅨ ﬁ"
private const val IA5_TEXT = "abcXYZ019.-@"

/** Attribute types and keys the generator uses, including non-RFC 4514 keywords, dotted OIDs and `OID.` prefixes. */
private val attributeSpecs = listOf(
    AttributeSpec("CN", "2.5.4.3", StringType.UTF8, UNICODE_TEXT),
    AttributeSpec("cn", "2.5.4.3", StringType.UTF8, UNICODE_TEXT),
    AttributeSpec("O", "2.5.4.10", StringType.UTF8, UNICODE_TEXT),
    AttributeSpec("OU", "2.5.4.11", StringType.UTF8, UNICODE_TEXT),
    AttributeSpec("L", "2.5.4.7", StringType.UTF8, ASCII_TEXT),
    AttributeSpec("ST", "2.5.4.8", StringType.UTF8, ASCII_TEXT),
    AttributeSpec("STREET", "2.5.4.9", StringType.UTF8, ASCII_TEXT),
    AttributeSpec("C", "2.5.4.6", StringType.PRINTABLE, "ATDEUS"),
    AttributeSpec("DC", Oids.DOMAIN_COMPONENT, StringType.IA5, IA5_TEXT),
    AttributeSpec("UID", "0.9.2342.19200300.100.1.1", StringType.UTF8, ASCII_TEXT),
    AttributeSpec("SERIALNUMBER", "2.5.4.5", StringType.PRINTABLE, "ABC0123"),
    AttributeSpec("EMAILADDRESS", "1.2.840.113549.1.9.1", StringType.IA5, IA5_TEXT),
    AttributeSpec("2.5.4.3", "2.5.4.3", StringType.UTF8, ASCII_TEXT),
    AttributeSpec("OID.2.5.4.3", "2.5.4.3", StringType.UTF8, ASCII_TEXT),
    AttributeSpec("oid.2.5.4.10", "2.5.4.10", StringType.UTF8, ASCII_TEXT),
)

private const val SPECIALS = ",+\"\\<>;"

/** Escapes [value] per RFC 4514 Section 2.4, writing some characters as hex pairs (UTF-8 for non-ASCII). */
private fun escape(value: String, random: Random): String = buildString {
    val cps = value.codePointList()
    cps.forEachIndexed { i, cp ->
        val c = buildString { appendCodePoint(cp) }
        val mustEscape = c in SPECIALS.map { it.toString() } || (i == 0 && (cp == ' '.code || cp == '#'.code)) || (i == cps.lastIndex && cp == ' '.code)
        when {
            cp >= 0x80 && random.nextInt(3) == 0 -> c.toByteArray(Charsets.UTF_8).forEach { append('\\').append("%02X".format(it)) }
            mustEscape && random.nextInt(4) == 0 -> append('\\').append("%02X".format(cp))
            mustEscape -> append('\\').append(c)
            else -> append(c)
        }
    }
}

/**
 * RFC 4514 strings with multi-valued RDNs, `#hexstring` and quoted values, and the legacy separators of RFC 2253
 * (`;`, spaces around `,` and `+`).
 */
private val generatedDns: Arb<GeneratedDn> = arbitrary { rs ->
    val random = rs.random
    val rdnStrings = mutableListOf<String>()
    val rdnModels = mutableListOf<List<OracleAttribute>>()
    repeat(random.nextInt(1, 5)) {
        val specs = attributeSpecs.shuffled(random).distinctBy { it.oid }.take(if (random.nextInt(5) == 0) 2 else 1)
        val atvStrings = mutableListOf<String>()
        val atvModels = mutableListOf<OracleAttribute>()
        for (spec in specs) {
            val length = if (spec.oid == "2.5.4.6") 2 else random.nextInt(0, 12)
            val text = (1..length).map { spec.alphabet[random.nextInt(spec.alphabet.length)] }.joinToString("")
                .let { t -> if (spec.type.encode(t) == null) t.filter { spec.type.encode(it.toString()) != null } else t }
            val tlv = spec.type.primitive(spec.type.encode(text)!!)
            val valueString = when (random.nextInt(6)) {
                0 -> "#" + tlv.derEncoded.hex()
                1 -> "\"" + text.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
                else -> escape(text, random)
            }
            atvStrings += "${spec.key}=$valueString"
            atvModels += OracleAttribute(spec.oid, spec.type, text, tlv)
        }
        rdnStrings += atvStrings.joinToString(if (random.nextInt(8) == 0) " + " else "+")
        rdnModels += atvModels
    }
    val separator = when (random.nextInt(10)) {
        0 -> ";"
        1 -> ", "
        else -> ","
    }
    // RFC 4514 writes the most specific RDN first; the RDNSequence stores it last.
    GeneratedDn(rdnStrings.joinToString(separator), OracleName(rdnModels.reversed()))
}
