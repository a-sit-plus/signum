package at.asitplus.signum.indispensable.pki.nameprep

import at.asitplus.signum.indispensable.pki.IntList
import at.asitplus.signum.indispensable.pki.LdapStringPrep
import at.asitplus.signum.indispensable.pki.NfkcCasefold
import at.asitplus.signum.indispensable.pki.codePointsOrNull
import at.asitplus.testballoon.matrix.matrixSuite
import com.ibm.icu.lang.UCharacter
import com.ibm.icu.text.Normalizer2
import com.ibm.icu.util.VersionInfo
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.property.Arb
import io.kotest.property.arbitrary.element
import io.kotest.property.arbitrary.list
import io.kotest.property.arbitrary.map

/*
 * Signum's RFC 4518 string preparation: its normalization against Unicode's NormalizationTest-17.0.0.txt and ICU4J at
 * Unicode 17 (Signum's tables), and the whole preparation against ICU4J's RFC4518_LDAP_CI profile at Unicode 3.2
 * (the RFC's tables).
 */

/** Each line of NormalizationTest-17.0.0.txt: the columns source, NFC, NFD, NFKC and NFKD. */
private val normalizationTest: List<List<String>> =
    requireNotNull(Corpora::class.java.getResourceAsStream("/rfc4518/NormalizationTest-17.0.0.txt")).bufferedReader().readLines()
        .map { it.substringBefore('#').trim() }.filter { it.isNotEmpty() && !it.startsWith("@") }
        .map { line -> line.split(';').take(5).map { column -> column.trim().split(' ').joinToString("") { Character.toString(it.toInt(16)) } } }

private fun IntList.string() = buildString { for (i in 0 until size) appendCodePoint(this@string[i]) }
private fun nfc(value: String) = NfkcCasefold.nfc(value.codePointsOrNull()!!).string()
private fun nfkcCasefold(value: String) = NfkcCasefold.apply(value.codePointsOrNull()!!).string()

private fun assignedIn(version: VersionInfo) = (0..0x10FFFF).filter { cp ->
    cp !in 0xD800..0xDFFF && UCharacter.getAge(cp).let { it > VersionInfo.getInstance(0) && it <= version }
}

/** Where Signum differs from RFC 4518 on characters assigned in Unicode 3.2, as the KDoc of LdapStringPrep explains. */
private val documentedDeviations: Set<Int> =
    setOf(0x2F868, 0x2F874, 0x2F91F, 0x2F95F, 0x2F9BF) + // CJK compatibility ideographs, corrected by Corrigendum #4
        setOf(0x04C0, 0x2132, 0x2183) + (0x10A0..0x10C5) + // capitals whose lower case came after Unicode 3.2
        setOf(0x115F, 0x1160, 0x17B4, 0x17B5, 0x3164, 0xFFA0) // default-ignorables, removed by NFKC_Casefold

private val assignedIn32 = assignedIn(VersionInfo.UNICODE_3_2).filter { it !in documentedDeviations }

/** Strings of Unicode 3.2 characters, built from NormalizationTest's own inputs and single characters. */
private val strings32: Arb<String> = run {
    val pieces = normalizationTest.map { it[0] }.filter { s -> s.codePoints().allMatch { it in assignedIn32 } } +
        assignedIn32.map(Character::toString)
    Arb.list(Arb.element(pieces), 0..6).map { it.joinToString("") }
}

val LdapStringPrepTest by matrixSuite {

    "NFC meets NormalizationTest-17.0.0.txt" {
        // The NFC of the first three columns is the second, the NFC of the last two the fourth.
        normalizationTest.filter { columns ->
            columns.take(3).any { nfc(it) != columns[1] } || columns.drop(3).any { nfc(it) != columns[3] }
        }.map { it.first().hex() }.take(20).shouldBeEmpty()
    }

    "NFKC_Casefold agrees with ICU" - {
        val icu = Normalizer2.getNFKCCasefoldInstance()
        "on every character assigned in Unicode 17" {
            assignedIn(VersionInfo.getInstance(17)).map(Character::toString).filter { nfkcCasefold(it) != icu.normalize(it) }
                .map { it.hex() }.take(20).shouldBeEmpty()
        }
        "on every input of NormalizationTest-17.0.0.txt" {
            normalizationTest.flatten().filter { nfkcCasefold(it) != icu.normalize(it) }.map { it.hex() }.take(20).shouldBeEmpty()
        }
    }

    "On characters assigned in Unicode 3.2, preparation agrees with ICU's RFC4518_LDAP_CI" - {
        "for every character, except the documented deviations" {
            val differing = assignedIn(VersionInfo.UNICODE_3_2).filter { cp ->
                Character.toString(cp).let { LdapStringPrep.prepare(it) != Rfc4518.prepare(it) }
            }
            differing.toSet() shouldBe documentedDeviations
        }
        property("for strings", strings32, iterations = 10_000, nameFn = { i, v -> "$i: ${v.hex().take(60)}" }) test { value ->
            LdapStringPrep.prepare(value)?.hex() shouldBe Rfc4518.prepare(value)?.hex()
        }
    }

    // What ICU's profile leaves out, checked on both Signum and the oracle.
    "Insignificant spaces follow RFC 4518 Section 2.6.1" - {
        data("input", listOf(
            "foo bar  " to " foo  bar ", // the RFC's own example
            "" to "  ",
            "   " to "  ",
            " a　 b\t" to " a  b ", // IDEOGRAPHIC SPACE and TAB map to SPACE first
            "a ́" to " a ́ ", // a SPACE followed by a combining mark is no space
        ), nameFn = { (input, _) -> input.hex().ifEmpty { "empty" } }) - { (input, expected) ->
            "in Signum" { LdapStringPrep.prepare(input) shouldBe expected }
            "in the oracle" { Rfc4518.prepare(input) shouldBe expected }
        }
    }

    "U+FFFD makes a value Undefined" - {
        "in Signum" { LdapStringPrep.prepare("a�") shouldBe null }
        "in the oracle, although ICU lets it through" { Rfc4518.prepare("a�") shouldBe null }
    }

    "Values with private-use, unassigned or non-characters, or unpaired surrogates are Undefined" - {
        data("value", listOf("a", "a󰀀", "a﷐", "a￿", "a\uD800", "a͸"), nameFn = { it.toList().joinToString(" ") { c -> "%04X".format(c.code) } }) test { value ->
            LdapStringPrep.prepare(value) shouldBe null
        }
    }

    "Characters assigned after Unicode 3.2 match case-insensitively" - {
        data("pair", listOf("ẞ" to "ss", "😀A" to "😀a", "ⴀ" to "Ⴀ"), nameFn = { (a, b) -> "${a.hex()} matches ${b.hex()}" }) test { (a, b) ->
            LdapStringPrep.prepare(a) shouldNotBe null
            LdapStringPrep.prepare(a) shouldBe LdapStringPrep.prepare(b)
        }
    }
}
