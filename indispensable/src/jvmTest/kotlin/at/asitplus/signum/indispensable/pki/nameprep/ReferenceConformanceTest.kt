package at.asitplus.signum.indispensable.pki.nameprep

import at.asitplus.testballoon.matrix.matrixSuite
import com.ibm.icu.text.StringPrep
import com.ibm.icu.text.StringPrepParseException
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.shouldBe
import io.kotest.property.Arb
import io.kotest.property.arbitrary.choice
import io.kotest.property.arbitrary.element
import io.kotest.property.arbitrary.int
import io.kotest.property.arbitrary.list
import io.kotest.property.arbitrary.map

/** One line of NormalizationTest-3.2.0.txt: columns c1..c5. */
private class NormalizationCase(val part: String, val line: Int, val c: List<List<Int>>)

private val normalizationCases: Map<String, List<NormalizationCase>> = run {
    var part = ""
    Unicode32.resourceLines("NormalizationTest-3.2.0.txt").withIndex().mapNotNull { (index, raw) ->
        val line = raw.substringBefore('#').trim()
        when {
            line.isEmpty() -> null
            line.startsWith("@") -> { part = line; null }
            else -> NormalizationCase(part, index + 1, line.split(';').take(5).map { column ->
                column.trim().split(' ').map { it.toInt(16) }
            })
        }
    }.groupBy { it.part }
}

/** ICU's RFC 4518 profile does steps 2 to 5; Section 2.6 is ours on top. */
private val icuLdapCi: StringPrep = StringPrep.getInstance(StringPrep.RFC4518_LDAP_CI)

/**
 * ICU4J's profile, with its one known deviation corrected: RFC 4518 Section 2.4 prohibits the REPLACEMENT CHARACTER
 * (U+FFFD), which ICU passes through. Across all 1,114,112 code points this is the only difference.
 */
private fun icuMapNormalizeProhibit(value: String): List<Int>? = try {
    icuLdapCi.prepare(value, StringPrep.DEFAULT).codePointList().takeIf { 0xFFFD !in it }
} catch (_: StringPrepParseException) {
    null
}

private fun List<Int>.hex() = joinToString(" ") { it.toString(16).uppercase().padStart(4, '0') }

/** Code points that exercise RFC 4518: every table entry plus combining marks, Hangul and compatibility characters. */
private val interestingCodePoints: List<Int> = buildList {
    addAll(Rfc4518.mapToNothing)
    addAll(Rfc4518.mapToSpace)
    addAll(Rfc3454.mapping("B.2").keys)
    addAll(Rfc3454.mapping("B.1").keys)
    addAll(listOf(0xE000, 0xFDD0, 0xFFFE, 0xD800, 0xFFFD, 0x0340, 0x0221, 0xE0001))
    addAll(0x0300..0x036F)                      // combining diacritics
    addAll(0x1100..0x1112); addAll(0x1161..0x1175); addAll(0x11A8..0x11C2); addAll(listOf(0xAC00, 0xD7A3))
    addAll(0xFF01..0xFF5E)                      // fullwidth forms
    addAll(0xFB00..0xFB06)                      // Latin ligatures
    addAll(0x2160..0x217F)                      // Roman numerals
    addAll(0x1D400..0x1D433)                    // mathematical bold letters
    addAll(listOf(0x00DF, 0x0130, 0x0131, 0x03A3, 0x03C2, 0x1E9E, 0x212A, 0x212B, 0x00C5, 0x0041, 0x0061))
    addAll(" -.'".map { it.code })
}.distinct()

private val referenceInputs: Arb<String> =
    Arb.list(
        Arb.choice(Arb.element(interestingCodePoints), Arb.element(interestingCodePoints), Arb.int(0..0x10FFFF)),
        1..8
    ).map { cps -> buildString { cps.forEach { appendCodePoint(it) } } }

val ReferenceConformanceTest by matrixSuite {

    "Unicode 3.2 normalization agrees with NormalizationTest-3.2.0.txt" - {
        data("in", normalizationCases.keys.toList(), nameFn = { it }) test { part ->
            val failures = normalizationCases.getValue(part).filter { t ->
                val (c1, c2, c3, c4, c5) = t.c
                !(Unicode32.nfc(c1) == c2 && Unicode32.nfc(c2) == c2 && Unicode32.nfc(c3) == c2 &&
                    Unicode32.nfc(c4) == c4 && Unicode32.nfc(c5) == c4 &&
                    Unicode32.nfd(c1) == c3 && Unicode32.nfd(c2) == c3 && Unicode32.nfd(c3) == c3 &&
                    Unicode32.nfd(c4) == c5 && Unicode32.nfd(c5) == c5 &&
                    listOf(c1, c2, c3, c4, c5).all { Unicode32.nfkc(it) == c4 } &&
                    listOf(c1, c2, c3, c4, c5).all { Unicode32.nfkd(it) == c5 })
            }.map { "line ${it.line}: ${it.c[0].hex()} -> NFKC ${Unicode32.nfkc(it.c[0]).hex()}, expected ${it.c[3].hex()}" }
            failures.take(20).shouldBeEmpty()
        }

        "code points absent from Part 1 are stable under every form" {
            val listed = normalizationCases.getValue("@Part1").map { it.c[0].single() }.toSet()
            val unstable = (0..0x10FFFF).asSequence()
                .filter { it !in listed && it !in 0xD800..0xDFFF }
                .filter { cp -> listOf(cp).let { Unicode32.nfkc(it) != it || Unicode32.nfd(it) != it } }
                .take(20).toList()
            unstable.shouldBeEmpty()
        }
    }

    "RFC 4518 map, normalize and prohibit agree with ICU4J's RFC4518_LDAP_CI profile" - {
        "for every single code point" {
            val disagreements = (0..0x10FFFF).asSequence().mapNotNull { cp ->
                val s = buildString { appendCodePoint(cp) }
                val ours = Rfc4518.mapNormalizeProhibit(s, foldCase = true)
                val icu = icuMapNormalizeProhibit(s)
                if (ours == icu) null else "U+${listOf(cp).hex()}: ours=${ours?.hex() ?: "Undefined"} icu=${icu?.hex() ?: "Undefined"}"
            }.toList()
            println("RFC 4518 vs ICU4J, single code points: ${disagreements.size} disagreements")
            disagreements.take(40).forEach(::println)
            disagreements.take(40).shouldBeEmpty()
        }

        property(
            "for strings of interesting code points",
            referenceInputs,
            iterations = 4096,
            nameFn = { index, value -> "$index: ${value.codePointList().hex().take(60)}" },
        ) test { value ->
            Rfc4518.mapNormalizeProhibit(value, foldCase = true)?.hex() shouldBe icuMapNormalizeProhibit(value)?.hex()
        }
    }

    "insignificant space handling follows RFC 4518 Section 2.6.1" - {
        val cases = listOf(
            "foo bar  " to " foo  bar ",          // the RFC's own example
            "" to "  ",
            "   " to "  ",
            "a" to " a ",
            " a　 b\t" to " a  b ", // separators and TAB map to SPACE first
            "a ́" to " a ́ ",           // a SPACE followed by a combining mark is no space
        )
        data("prepares", cases, nameFn = { (input, _) -> input.codePointList().hex().ifEmpty { "empty" } }) test { (input, expected) ->
            Rfc4518.prepare(input, MatchingRule.CASE_IGNORE)?.codePointList()?.hex() shouldBe expected.codePointList().hex()
        }
        "telephone numbers drop spaces and hyphens" {
            Rfc4518.prepare(" -123  456 −", MatchingRule.TELEPHONE_NUMBER) shouldBe "123456"
        }
        "numeric strings drop spaces" {
            Rfc4518.prepare("  123  456  ", MatchingRule.NUMERIC_STRING) shouldBe "123456"
        }
    }
}

private operator fun <T> List<T>.component5() = this[4]
