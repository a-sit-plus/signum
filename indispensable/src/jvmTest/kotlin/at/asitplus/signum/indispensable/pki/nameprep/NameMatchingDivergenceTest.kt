package at.asitplus.signum.indispensable.pki.nameprep

import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.property.Arb
import io.kotest.property.arbitrary.arbitrary
import kotlin.random.Random

/** A generated RFC 4514 string and the name it is meant to denote. */
internal class GeneratedDn(val text: String, val intended: ReferenceName, val features: Set<String>) {
    override fun toString() = text
}

private class AttributeSpec(val key: String, val oid: String, val type: StringType, val alphabet: String, val feature: String? = null)

private const val ASCII_TEXT = "abcXYZ019 .-'(),+\"\\<>;=#"
private val UNICODE_TEXT = ASCII_TEXT + "\u00E9\u00DF\u6771\u00C5\u2168\u00A0\uFB01"
private const val IA5_TEXT = "abcXYZ019.-@"

private val attributeSpecs = listOf(
    AttributeSpec("CN", "2.5.4.3", StringType.UTF8, UNICODE_TEXT),
    AttributeSpec("cn", "2.5.4.3", StringType.UTF8, UNICODE_TEXT, "lower-case key"),
    AttributeSpec("O", "2.5.4.10", StringType.UTF8, UNICODE_TEXT),
    AttributeSpec("OU", "2.5.4.11", StringType.UTF8, UNICODE_TEXT),
    AttributeSpec("L", "2.5.4.7", StringType.UTF8, ASCII_TEXT),
    AttributeSpec("ST", "2.5.4.8", StringType.UTF8, ASCII_TEXT),
    AttributeSpec("STREET", "2.5.4.9", StringType.UTF8, ASCII_TEXT),
    AttributeSpec("C", "2.5.4.6", StringType.PRINTABLE, "ATDEUS"),
    AttributeSpec("DC", Oids.DOMAIN_COMPONENT, StringType.IA5, IA5_TEXT),
    AttributeSpec("UID", "0.9.2342.19200300.100.1.1", StringType.UTF8, ASCII_TEXT),
    AttributeSpec("SERIALNUMBER", "2.5.4.5", StringType.PRINTABLE, "ABC0123", "non-RFC 4514 keyword"),
    AttributeSpec("EMAILADDRESS", "1.2.840.113549.1.9.1", StringType.IA5, IA5_TEXT, "non-RFC 4514 keyword"),
    AttributeSpec("2.5.4.3", "2.5.4.3", StringType.UTF8, ASCII_TEXT, "dotted OID"),
    AttributeSpec("OID.2.5.4.3", "2.5.4.3", StringType.UTF8, ASCII_TEXT, "OID. prefix"),
    AttributeSpec("oid.2.5.4.10", "2.5.4.10", StringType.UTF8, ASCII_TEXT, "OID. prefix"),
    AttributeSpec("1.2.3.4", "1.2.3.4", StringType.UTF8, ASCII_TEXT, "unknown OID"),
)

private val SPECIALS = ",+\"\\<>;"

/** Escapes [value] per RFC 4514 Section 2.4, optionally writing some characters as UTF-8 hex pairs. */
private fun escape(value: String, random: Random, features: MutableSet<String>): String = buildString {
    val cps = value.codePointList()
    cps.forEachIndexed { i, cp ->
        val c = buildString { appendCodePoint(cp) }
        val first = i == 0
        val last = i == cps.lastIndex
        when {
            cp >= 0x80 && random.nextInt(3) == 0 -> {
                features += "hex-pair escape (UTF-8)"
                c.toByteArray(Charsets.UTF_8).forEach { append('\\').append("%02X".format(it)) }
            }
            c in SPECIALS.map { it.toString() } || (first && (cp == ' '.code || cp == '#'.code)) || (last && cp == ' '.code) -> {
                if (random.nextInt(4) == 0) {
                    features += "hex-pair escape (ASCII)"
                    append('\\').append("%02X".format(cp))
                } else {
                    features += "backslash escape"
                    append('\\').append(c)
                }
            }
            else -> append(c)
        }
    }
}

private val generatedDns: Arb<GeneratedDn> = arbitrary { rs ->
    val random = rs.random
    val features = mutableSetOf<String>()
    val rdnCount = random.nextInt(1, 5)
    val rdnStrings = mutableListOf<String>()
    val rdnModels = mutableListOf<List<ReferenceAttribute>>()
    repeat(rdnCount) {
        val specs = attributeSpecs.shuffled(random).distinctBy { it.oid }.take(if (random.nextInt(5) == 0) 2 else 1)
        if (specs.size > 1) features += "multi-valued RDN"
        val atvStrings = mutableListOf<String>()
        val atvModels = mutableListOf<ReferenceAttribute>()
        for (spec in specs) {
            spec.feature?.let(features::add)
            val length = if (spec.oid == "2.5.4.6") 2 else random.nextInt(0, 12)
            val text = (1..length).map { spec.alphabet[random.nextInt(spec.alphabet.length)] }.joinToString("")
                .let { t -> if (spec.type.encode(t) == null) t.filter { spec.type.encode(it.toString()) != null } else t }
            if (text.isEmpty()) features += "empty value"
            val tlv = spec.type.primitive(spec.type.encode(text)!!)
            val valueString = when (random.nextInt(6)) {
                0 -> { features += "#hexstring"; "#" + tlv.derEncoded.hex() }
                1 -> {
                    features += "quoted (RFC 2253 legacy)"
                    "\"" + text.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
                }
                else -> escape(text, random, features)
            }
            atvStrings += "${spec.key}=$valueString"
            atvModels += ReferenceAttribute(spec.oid, spec.type, text, tlv)
        }
        rdnStrings += atvStrings.joinToString(if (random.nextInt(8) == 0) " + ".also { features += "spaces around separators (legacy)" } else "+")
        rdnModels += atvModels
    }
    val separator = when (random.nextInt(10)) {
        0 -> ";".also { features += "semicolon separator (legacy)" }
        1 -> ", ".also { features += "spaces around separators (legacy)" }
        else -> ","
    }
    if (features.isEmpty()) features += "plain"
    // RFC 4514 writes the most specific RDN first; the RDNSequence stores it last.
    GeneratedDn(rdnStrings.joinToString(separator), ReferenceName(rdnModels.reversed()), features)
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

private fun referenceMatch(a: ByteArray, b: ByteArray): Boolean? {
    val ra = NameImpl.Reference.tryParse(a).getOrNull() ?: return null
    val rb = NameImpl.Reference.tryParse(b).getOrNull() ?: return null
    return ra == rb
}

/** Signum's equals/hashCode contract violations found anywhere in the harness. */
private val signumContractViolations = mutableListOf<String>()

private fun checkSignumContract(a: ByteArray, b: ByteArray) {
    val na = NameImpl.Signum.tryParse(a).getOrNull() ?: return
    val nb = NameImpl.Signum.tryParse(b).getOrNull() ?: return
    val ab = na == nb
    if (ab != (nb == na)) synchronized(signumContractViolations) { signumContractViolations += "asymmetric: ${describe(a)} vs ${describe(b)}" }
    if (ab && na.hashCode() != nb.hashCode()) synchronized(signumContractViolations) { signumContractViolations += "equal, different hash: ${describe(a)} vs ${describe(b)}" }
}

// Sequential: the last test writes the report the others have recorded into.
val NameMatchingDivergenceTest by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {

    run {
        val vectors = Corpora.boringSslVectors
        val pairs = listOf(
            "verify_name_match_fuzzer", "verify_name_match_verifynameinsubtree_fuzzer"
        ).flatMap(Corpora::boringSslPairs)
        val seeds: List<NameSample> = (vectors.values + Corpora.boringSslNormalizeInputs + Corpora.certificateNames + pairs.flatMap { it.toList() })
            .distinctBy { it.der.hex() }
        DivergenceReport.note(
            "Corpora",
            "${vectors.size} BoringSSL name vectors, ${pairs.size} BoringSSL fuzzer name pairs, " +
                "${Corpora.boringSslNormalizeInputs.size} NormalizeName inputs, ${Corpora.certificateNames.size} issuer/subject names " +
                "from BoringSSL cert_corpus and OpenSSL x509: ${seeds.size} distinct DER inputs."
        )

        "the reference" - {
            "meets BoringSSL's expectations except for TeletexString and domainComponent whitespace" {
                val failures = boringSslExpectations(vectors.keys).mapNotNull { (a, b, expected) ->
                    val actual = referenceMatch(vectors.getValue(a).der, vectors.getValue(b).der)
                    val outcome = when {
                        actual == expected -> "agrees"
                        // RFC 4518 Section 2.1 leaves TeletexString a local matter; we read it as Latin-1, BoringSSL compares bytes.
                        "T61" in a + b -> "differs (T61 read as Latin-1)"
                        // RFC 5280 Section 7.3: domainComponent is a case-insensitive exact match; BoringSSL folds its spaces.
                        "dupetype" in a -> "differs (domainComponent spaces significant, RFC 5280 7.3)"
                        else -> "differs"
                    }
                    DivergenceReport.record("Reference vs BoringSSL unit test expectations", "reference", outcome, "$a vs $b: expected $expected, reference $actual")
                    "$a vs $b: expected $expected, got $actual".takeIf { outcome == "differs" }
                }
                failures.shouldBeEmpty()
            }

            "rejects BoringSSL's invalid vectors" {
                vectors.filterKeys { it.startsWith("invalid-") }
                    .filter { (_, sample) -> NameImpl.Reference.tryParse(sample.der).isSuccess }.keys.shouldBeEmpty()
            }
        }

        "corpus names (report only)" - {
            "parse like the reference" {
                for (sample in seeds) {
                    val reference = NameImpl.Reference.tryParse(sample.der).isSuccess
                    for (impl in NameImpl.implementations) {
                        val accepted = impl.tryParse(sample.der).isSuccess
                        val outcome = when {
                            accepted && reference -> "both accept"
                            !accepted && !reference -> "both reject"
                            accepted -> "accepts, reference rejects"
                            else -> "rejects, reference accepts"
                        }
                        DivergenceReport.record("Parsing corpus DER", impl.id, outcome,
                            "$sample ${describe(sample.der)} ${impl.tryParse(sample.der).exceptionOrNull()?.message?.take(80) ?: ""}".takeIf { "reference" in outcome })
                    }
                }
            }

            "survive a DER round trip through Signum" {
                for (sample in seeds) {
                    if (NameImpl.Signum.tryParse(sample.der).isFailure) continue
                    val bytes = runCatching { signumDer(sample.der) }.getOrNull()
                    DivergenceReport.record("Signum DER round trip", sample.source,
                        if (bytes?.contentEquals(sample.der) == true) "identical" else "differs",
                        if (bytes?.contentEquals(sample.der) == true) null else "$sample ${sample.der.hex().take(80)} -> ${bytes?.hex()?.take(80)}")
                }
            }

            "survive the RFC 4514 string form" {
                for (sample in seeds) {
                    val original = runCatching { ReferenceName.parse(sample.der) }.getOrNull() ?: continue
                    // A string form cannot carry content that is invalid for its string type; only well-defined names can round-trip.
                    if (original.undefinedCauses.isNotEmpty()) {
                        DivergenceReport.record("String round trip: written by, re-read by", "(skipped)", "input has Undefined values")
                        continue
                    }
                    val strings = listOfNotNull(
                        runCatching { NameImpl.Signum.toString(sample.der) }.getOrNull()?.let { "signum" to it },
                        runCatching { NameImpl.BouncyCastle.toString(sample.der) }.getOrNull()?.let { "bc" to it },
                        runCatching { NameImpl.Jca.parse(sample.der).getName(javax.security.auth.x500.X500Principal.RFC2253) }.getOrNull()?.let { "jca" to it },
                    )
                    for ((writer, string) in strings) for (reader in NameImpl.implementations) {
                        val reparsed = runCatching { reader.parseString(string) }
                        val outcome = reparsed.fold(
                            onSuccess = { der -> if (runCatching { ReferenceName.parse(der) == original }.getOrDefault(false)) "same name" else "different name" },
                            onFailure = { "rejected" },
                        )
                        DivergenceReport.record("String round trip: written by, re-read by", "$writer -> ${reader.id}", outcome,
                            if (outcome == "same name") null else "$string  [${describe(sample.der)}] -> ${reparsed.getOrNull()?.let(::describe) ?: reparsed.exceptionOrNull()?.message?.take(80)}")
                    }
                }
            }

            "match BoringSSL's vectors like the reference" {
                val all = vectors.values.toList()
                for (a in all) for (b in all) {
                    val reference = referenceMatch(a.der, b.der) ?: continue
                    checkSignumContract(a.der, b.der)
                    for (impl in NameImpl.implementations)
                        DivergenceReport.record("BoringSSL name vectors, all pairs", impl.id, verdict(impl, a.der, b.der, reference),
                            "${a.label} vs ${b.label}: reference $reference${undefinedNote(a.der, b.der)}".takeIf { isDisagreement(verdict(impl, a.der, b.der, reference)) })
                }
            }

            "match BoringSSL's fuzzer pairs like the reference" {
                for ((a, b) in pairs) {
                    val reference = referenceMatch(a.der, b.der)
                    checkSignumContract(a.der, b.der)
                    for (impl in NameImpl.implementations) {
                        val outcome = if (reference == null) "reference rejects" else verdict(impl, a.der, b.der, reference)
                        DivergenceReport.record("BoringSSL fuzzer pairs", impl.id, outcome,
                            "${describe(a.der)} vs ${describe(b.der)}${undefinedNote(a.der, b.der)}".takeIf { isDisagreement(outcome) })
                    }
                }
            }

            data("mutated by", Mutation.entries, nameFn = { it.description }) test { mutation ->
                for (sample in seeds) {
                    val original = runCatching { ReferenceName.parse(sample.der) }.getOrNull() ?: continue
                    val mutated = mutation.apply(original) ?: continue
                    val reference = original == ReferenceName.parse(mutated)
                    checkSignumContract(sample.der, mutated)
                    val row = "${mutation.name} (reference: ${if (reference) "match" else "no match"})"
                    for (impl in NameImpl.implementations) {
                        val outcome = verdict(impl, sample.der, mutated, reference)
                        DivergenceReport.record("Corpus names, mutated", row, "${impl.id}: $outcome",
                            "$sample ${describe(sample.der)}  vs  ${describe(mutated)}${undefinedNote(sample.der, mutated)}".takeIf { isDisagreement(outcome) })
                    }
                }
            }
        }
    }

    property(
        "generated RFC 4514 strings (report only)",
        generatedDns,
        iterations = 3000,
        nameFn = { index, value -> "$index: ${value.text.take(60)}" },
    ) test { dn ->
        for (impl in NameImpl.implementations) {
            val parsed = runCatching { impl.parseString(dn.text) }
            val outcome = parsed.fold(
                onSuccess = { der -> if (runCatching { ReferenceName.parse(der) == dn.intended }.getOrDefault(false)) "means what it says" else "means something else" },
                onFailure = { "rejected" },
            )
            val example = when (outcome) {
                "means something else" -> "${dn.text}  intended [${describe(dn.intended.encode())}]  got [${describe(parsed.getOrThrow())}]"
                "rejected" -> "${dn.text}  (${parsed.exceptionOrNull()?.let { it::class.simpleName + ": " + it.message?.take(60) }})"
                else -> null
            }
            for (feature in dn.features + "all") DivergenceReport.record("Generated RFC 4514 strings, by feature", feature, "${impl.id}: $outcome", example)
        }
    }

    "Signum's equal names are symmetric and have equal hashes" {
        signumContractViolations.take(20).shouldBeEmpty()
    }

    "the report is written" {
        val file = DivergenceReport.write()
        println("Name matching divergence report: ${file.absolutePath}")
    }
}

private fun signumDer(der: ByteArray): ByteArray = Name.fromAsn1(der).asn1.toDer()
