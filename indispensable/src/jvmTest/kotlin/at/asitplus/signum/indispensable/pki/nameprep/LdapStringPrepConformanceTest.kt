package at.asitplus.signum.indispensable.pki.nameprep

import at.asitplus.signum.indispensable.pki.IntList
import at.asitplus.signum.indispensable.pki.LdapStringPrep
import at.asitplus.signum.indispensable.pki.Nfkc
import at.asitplus.testballoon.matrix.matrixSuite
import com.ibm.icu.lang.UCharacter
import com.ibm.icu.util.VersionInfo
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.shouldBe
import io.kotest.property.Arb
import io.kotest.property.arbitrary.choice
import io.kotest.property.arbitrary.element
import io.kotest.property.arbitrary.list
import io.kotest.property.arbitrary.map

/*
 * Checks Signum's RFC 4518 string preparation (commonMain, Unicode 17.0.0 tables) against Unicode's
 * NormalizationTest-17.0.0.txt and, on characters assigned in Unicode 3.2, against the oracle (ICU4J's
 * RFC4518_LDAP_CI profile plus insignificant space handling).
 */

private class NormalizationLine(val part: String, val line: Int, val columns: List<List<Int>>)

private val normalizationTest17: Map<String, List<NormalizationLine>> = run {
    val lines = requireNotNull(Corpora::class.java.getResourceAsStream("/rfc4518/NormalizationTest-17.0.0.txt"))
        .bufferedReader().readLines()
    var part = ""
    lines.withIndex().mapNotNull { (index, raw) ->
        val line = raw.substringBefore('#').trim()
        when {
            line.isEmpty() -> null
            line.startsWith("@") -> { part = line; null }
            else -> NormalizationLine(part, index + 1, line.split(';').take(5).map { c -> c.trim().split(' ').map { it.toInt(16) } })
        }
    }.groupBy { it.part }
}

private fun nfkc(cps: List<Int>): List<Int> = Nfkc.normalize(IntList(cps.size).also { l -> cps.forEach(l::add) }).toList()

private fun String.hexCodePoints() = codePointList().hex()

/**
 * Where Unicode 17.0.0 legitimately differs from Unicode 3.2 on characters assigned in 3.2 (see LdapStringPrep):
 * five CJK compatibility ideographs that Corrigendum #4 corrected, and capital letters whose lower case came later.
 */
private val documentedDeviations: Set<Int> =
    setOf(0x2F868, 0x2F874, 0x2F91F, 0x2F95F, 0x2F9BF, 0x04C0, 0x2132, 0x2183) + (0x10A0..0x10C5)

private fun isAssignedIn32(cp: Int) = UCharacter.getAge(cp).let { it > VersionInfo.getInstance(0) && it <= VersionInfo.UNICODE_3_2 }

private val assignedIn32: List<Int> = (0..0x10FFFF).filter { isAssignedIn32(it) && it !in 0xD800..0xDFFF }

/** Strings of characters assigned in Unicode 3.2, biased towards those RFC 4518 treats specially. */
private val strings32: Arb<String> = run {
    val interesting = (
        (0x0000..0x00FF) + (0x0100..0x024F) + (0x0370..0x03FF) + (0x0400..0x04FF) + (0x0531..0x0587) + // cased scripts
            (0x0300..0x036F) + (0x1100..0x1112) + (0x1161..0x1175) + (0x11A8..0x11C2) + listOf(0xAC00, 0xD7A3) +
            (0x1E00..0x1FFF) + (0x2000..0x206F) + (0x2100..0x218F) + (0x3000..0x3000) + (0xFB00..0xFB06) +
            (0xFE00..0xFE0F) + (0xFF01..0xFF5E) + (0x1D400..0x1D433) + listOf(0x034F, 0x06DD, 0x070F, 0x1806, 0x180B, 0xFEFF, 0xFFFC)
        ).filter { isAssignedIn32(it) && it !in documentedDeviations }.distinct()
    val all = assignedIn32.filter { it !in documentedDeviations }
    Arb.list(Arb.choice(Arb.element(interesting), Arb.element(interesting), Arb.element(all)), 0..10)
        .map { cps -> buildString { cps.forEach { appendCodePoint(it) } } }
}

val LdapStringPrepConformanceTest by matrixSuite {

    "NFKC agrees with NormalizationTest-17.0.0.txt" - {
        data("in", normalizationTest17.keys.toList(), nameFn = { it }) test { part ->
            normalizationTest17.getValue(part).filter { t -> t.columns.any { nfkc(it) != t.columns[3] } }
                .map { "line ${it.line}: ${it.columns[0].hex()} -> ${nfkc(it.columns[0]).hex()}, expected ${it.columns[3].hex()}" }
                .take(20).shouldBeEmpty()
        }

        "code points absent from Part 1 are stable" {
            val listed = normalizationTest17.getValue("@Part1").map { it.columns[0].single() }.toSet()
            (0..0x10FFFF).asSequence().filter { it !in listed && it !in 0xD800..0xDFFF }
                .filter { nfkc(listOf(it)) != listOf(it) }.map { "%04X".format(it) }.take(20).toList().shouldBeEmpty()
        }
    }

    "on characters assigned in Unicode 3.2, preparation agrees with the oracle" - {
        "for every single code point, except the documented deviations" {
            val differing = assignedIn32.filter { cp ->
                val s = buildString { appendCodePoint(cp) }
                LdapStringPrep.prepare(s) != Rfc4518Oracle.prepare(s)
            }.toSet()
            (differing - documentedDeviations).map { "%04X".format(it) }.shouldBeEmpty()
            (documentedDeviations - differing).map { "%04X".format(it) }.shouldBeEmpty()
        }

        property("for strings", strings32, iterations = 4096, nameFn = { i, v -> "$i: ${v.hexCodePoints().take(60)}" }) test { value ->
            LdapStringPrep.prepare(value)?.hexCodePoints() shouldBe Rfc4518Oracle.prepare(value)?.hexCodePoints()
        }
    }

    "characters assigned after Unicode 3.2 are prepared, not Undefined" - {
        data(
            "pair", listOf("ẞ" to "ss", "😀A" to "😀a", "ⴀ" to "Ⴀ", "ȡ" to "ȡ"),
            nameFn = { (a, b) -> "${a.hexCodePoints()} matches ${b.hexCodePoints()}" },
        ) test { (a, b) ->
            LdapStringPrep.prepare(a).let { it shouldBe LdapStringPrep.prepare(b); (it != null) shouldBe true }
        }
    }

    "Undefined values" - {
        data(
            "value", listOf("a\uE000", "a\uDB80\uDC00", "a\uFFFD", "a\uFDD0", "a\uFFFF", "a\uD800", "a\u0378"),
            nameFn = { it.map { c -> "%04X".format(c.code) }.joinToString(" ") },
        ) test { value ->
            LdapStringPrep.prepare(value) shouldBe null
        }
    }
}
