package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.pki.X500AttributeTypeAndValue
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.withClue
import io.kotest.matchers.comparables.shouldBeLessThan
import io.kotest.matchers.shouldBe
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.measureTime

/** A single-attribute RDN whose value is the UTF8String [text]. */
private fun utf8Rdn(oid: String, text: String) = RelativeDistinguishedName(
    AttributeTypeAndValue.fromAsn1(
        X500AttributeTypeAndValue(ObjectIdentifier(oid), Asn1Primitive(Asn1Element.Tag.STRING_UTF8, text.encodeToByteArray()))
    )
)

private val ACUTE = Char(0x0301)       // COMBINING ACUTE ACCENT, canonical combining class 230
private val GRAVE_BELOW = Char(0x0316) // COMBINING GRAVE ACCENT BELOW, canonical combining class 220

/** 'a', then [marks] U+0301 (ccc 230), then [marks] U+0316 (ccc 220): canonical ordering must move every 220 past every 230. */
private fun adversarialText(marks: Int) = "a" + ACUTE.toString().repeat(marks) + GRAVE_BELOW.toString().repeat(marks)

/** Time to hash a fresh RDN (matchKeys is lazy, so each measurement needs its own instance). */
private fun hashTime(oid: String, marks: Int): Duration {
    val rdn = utf8Rdn(oid, adversarialText(marks))
    var hash = 0
    return measureTime { hash = rdn.hashCode() }.also { check(hash == rdn.hashCode()) }
}

private class AttributeTypeCase(val description: String, val oid: String)

/**
 * RDN matching puts combining marks in canonical order in linear time, so a long run of marks costs no more than its length.
 * Sequential, unlike the module's default: the timing cases must not compete with each other for the CPU.
 */
val NameCombiningMarkOrderingTest by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {

    "Combining marks in a different order still make RDNs match" {
        utf8Rdn("2.5.4.3", "a$ACUTE$GRAVE_BELOW") shouldBe utf8Rdn("2.5.4.3", "a$GRAVE_BELOW$ACUTE")
    }

    "Preparing a value with a long run of combining marks takes linear time" - {
        data(
            "attribute type",
            listOf(AttributeTypeCase("commonName", "2.5.4.3"), AttributeTypeCase("an attribute type no provider knows", "1.2.3.4")),
            nameFn = { it.description },
        ) test { type ->
            repeat(3) { hashTime(type.oid, 1_000).also { } } // warm up
            val baseline = hashTime(type.oid, 1_000)   //  ~8 KB of UTF-8
            val amplified = hashTime(type.oid, 16_000) // ~64 KB of UTF-8: 16x the input
            // Linear work grows 16x; a quadratic sort would grow 256x (about 9 s on the JVM for the large case).
            withClue("baseline $baseline, amplified $amplified") {
                amplified shouldBeLessThan baseline * 40 + 500.milliseconds
            }
        }
    }
}
