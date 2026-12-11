package at.asitplus.signum.indispensable.pki.nameprep

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.TextAttributeTypeAndValue
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldNotBeEmpty
import io.kotest.matchers.shouldBe
import io.kotest.property.Arb
import io.kotest.property.arbitrary.arbitrary
import kotlin.random.Random

/*
 * Signum's Name against the oracle (Oracle.kt) on third-party names (Corpora.kt) and their mutations, and on
 * generated RFC 4514 strings. Names on which a documented decision lets Signum differ (OracleName.deviation)
 * are left out of the comparison.
 */

private val vectors = Corpora.boringSslVectors
private val seeds = (vectors.values + Corpora.boringSslFuzzerNames + Corpora.certificateNames).distinctBy { it.der.toHexString() }

private fun signumOrNull(der: ByteArray): Name? = catchingUnwrapped { Name.fromAsn1(der) }.getOrNull()

/** The pairs both sides of which the oracle reads and Signum must match like the oracle. */
private fun comparable(pairs: List<Pair<ByteArray, ByteArray>>) = pairs.filter { (a, b) ->
    listOf(a, b).all { OracleName.parseOrNull(it)?.deviation == null && OracleName.parseOrNull(it) != null }
}

/** Where Signum's verdict on a pair differs from the oracle's. */
private fun disagreements(pairs: List<Pair<ByteArray, ByteArray>>) = pairs.mapNotNull { (a, b) ->
    val (oa, ob) = OracleName.parse(a) to OracleName.parse(b)
    val (sa, sb) = (signumOrNull(a) ?: return@mapNotNull "rejected: $oa") to (signumOrNull(b) ?: return@mapNotNull "rejected: $ob")
    when {
        (sa == sb) != (oa == ob) -> if (sa == sb) "false match: $oa vs $ob" else "missed match: $oa vs $ob"
        sa == sb && sa.hashCode() != sb.hashCode() -> "equal, but different hash codes: $oa vs $ob"
        else -> null
    }
}

/** Every attribute exactly: its text without the insignificant leading and trailing spaces, or its DER. */
private fun Name.attributesExactly() = relativeDistinguishedNames.map { rdn ->
    rdn.attrsAndValues.map { if (it is TextAttributeTypeAndValue) "${it.oid}=${it.text.trim(' ')}" else "${it.oid}#${it.asn1.toDer().toHexString()}" }.sorted()
}

val NameMatchingCorpusTest by matrixSuite {

    "Signum rejects BoringSSL's invalid name vectors" {
        vectors.filterKeys { it.startsWith("invalid-") }.filterValues { signumOrNull(it.der) != null }.keys.shouldBeEmpty()
    }

    "corpus names" - {
        "that the oracle reads are accepted, unless they repeat an attribute type" {
            seeds.filter { OracleName.parseOrNull(it.der)?.let { o -> o.deviation != "repeated attribute type (D10)" } == true }
                .filter { signumOrNull(it.der) == null }.map { "$it: ${OracleName.parse(it.der)}" }.shouldBeEmpty()
        }

        "that the oracle cannot read are rejected" {
            seeds.filter { OracleName.parseOrNull(it.der) == null && signumOrNull(it.der) != null }.map { it.toString() }.shouldBeEmpty()
        }

        "that repeat an attribute type are rejected" {
            val repeating = seeds.filter { OracleName.parseOrNull(it.der)?.deviation == "repeated attribute type (D10)" }
            repeating.shouldNotBeEmpty()
            repeating.filter { signumOrNull(it.der) != null }.map { it.toString() }.shouldBeEmpty()
        }

        "re-encode unchanged" {
            seeds.mapNotNull { sample ->
                val reencoded = signumOrNull(sample.der)?.asn1?.toDer() ?: return@mapNotNull null
                "$sample: ${sample.der.toHexString()} -> ${reencoded.toHexString()}".takeUnless { reencoded.contentEquals(sample.der) }
            }.shouldBeEmpty()
        }

        "keep every attribute through the RFC 4514 string form" {
            val names = seeds.map { it.der } + seeds.flatMap { sample ->
                val oracle = OracleName.parseOrNull(sample.der) ?: return@flatMap emptyList()
                Mutation.entries.mapNotNull { it.apply(oracle) }
            }
            names.mapNotNull { der ->
                val name = signumOrNull(der) ?: return@mapNotNull null
                val string = name.toRfc4514String()
                val reparsed = catchingUnwrapped { Name.fromString(string) }.getOrElse { return@mapNotNull "$string: ${it.message}" }
                "$string -> ${reparsed.toRfc4514String()}".takeUnless { reparsed.attributesExactly() == name.attributesExactly() }
            }.take(20).shouldBeEmpty()
        }
    }

    "Signum matches like the oracle" - {
        "on all pairs of BoringSSL's name vectors" {
            val all = vectors.values.map { it.der }
            val pairs = comparable(all.flatMap { a -> all.map { b -> a to b } })
            pairs.shouldNotBeEmpty()
            disagreements(pairs).take(20).shouldBeEmpty()
        }

        "on corpus names" - {
            data("mutated by", Mutation.entries, nameFn = { it.description }) test { mutation ->
                val pairs = comparable(seeds.mapNotNull { sample -> OracleName.parseOrNull(sample.der)?.let(mutation::apply)?.let { sample.der to it } })
                pairs.shouldNotBeEmpty()
                disagreements(pairs).take(20).shouldBeEmpty()
            }
        }
    }

    property("Signum parses RFC 4514 strings into the name they denote", rfc4514Strings, iterations = 3000,
        nameFn = { index, value -> "$index: ${value.string.take(60)}" }) test { generated ->
        OracleName.parse(Name.fromString(generated.string).asn1.toDer()) shouldBe generated.name
    }
}

private const val ASCII = "abcXYZ019 .-'(),+\"\\<>;=#"
private const val UNICODE = ASCII + "éß東ÅⅨﬁ"
private const val IA5 = "abcXYZ019.-@"

/** An attribute type, the keys that name it in a string (keywords, dotted OIDs, `OID.` prefixes), and the characters of its values. */
private class AttributeKind(val oid: String, val keys: List<String>, val alphabet: String)

private val attributeKinds = listOf(
    AttributeKind("2.5.4.3", listOf("CN", "cn", "2.5.4.3", "OID.2.5.4.3"), UNICODE),
    AttributeKind("2.5.4.10", listOf("O", "oid.2.5.4.10"), UNICODE),
    AttributeKind("2.5.4.11", listOf("OU"), UNICODE),
    AttributeKind("2.5.4.7", listOf("L"), ASCII),
    AttributeKind("2.5.4.8", listOf("ST"), ASCII),
    AttributeKind("2.5.4.9", listOf("STREET"), ASCII),
    AttributeKind("0.9.2342.19200300.100.1.1", listOf("UID"), ASCII),
    AttributeKind("2.5.4.6", listOf("C"), "ATDEUS"),
    AttributeKind("0.9.2342.19200300.100.1.25", listOf("DC"), IA5),
    AttributeKind("1.2.840.113549.1.9.1", listOf("EMAILADDRESS"), IA5),
)

/** An RFC 4514 string and the name it denotes. */
private class GeneratedName(val string: String, val name: OracleName) {
    override fun toString() = string
}

/**
 * RFC 4514 strings with multi-valued RDNs, hex-pair escapes, `#hexstring` and quoted values, and the separators of
 * RFC 1779 (`;`, spaces around `,` and `+`).
 */
private val rfc4514Strings: Arb<GeneratedName> = arbitrary { rs ->
    val random = rs.random
    val rdns = List(random.nextInt(1, 5)) {
        attributeKinds.shuffled(random).take(if (random.nextInt(5) == 0) 2 else 1)
            .map { kind -> kind to String(CharArray(if (kind.oid == "2.5.4.6") 2 else random.nextInt(12)) { kind.alphabet.random(random) }) }
    }
    val string = rdns.joinToString(listOf(",", ",", ",", ", ", ";").random(random)) { rdn ->
        rdn.joinToString(if (random.nextInt(8) == 0) " + " else "+") { (kind, text) -> "${kind.keys.random(random)}=${valueString(text, random)}" }
    }
    // RFC 4514 writes the last RDN of the sequence first.
    GeneratedName(string, OracleName(rdns.reversed().map { rdn -> rdn.map { (kind, text) -> OracleAttribute(kind.oid, StringType.UTF8.encode(text)!!) } }))
}

private fun valueString(text: String, random: Random) = when (random.nextInt(6)) {
    0 -> "#" + StringType.UTF8.encode(text)!!.derEncoded.toHexString()
    1 -> "\"" + text.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
    else -> escape(text, random)
}

/** RFC 4514 Section 2.4 escaping, writing some characters as hex pairs (UTF-8 for non-ASCII). */
private fun escape(text: String, random: Random) = text.mapIndexed { i, c ->
    val special = c in ",+\"\\<>;" || (c == ' ' && (i == 0 || i == text.lastIndex)) || (c == '#' && i == 0)
    when {
        (special || c.code >= 0x80) && random.nextInt(3) == 0 -> c.toString().toByteArray().joinToString("") { "\\%02X".format(it) }
        special -> "\\$c"
        else -> c.toString()
    }
}.joinToString("")
