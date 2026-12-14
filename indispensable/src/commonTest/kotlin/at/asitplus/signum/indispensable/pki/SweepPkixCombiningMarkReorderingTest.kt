// Target: indispensable, src/commonTest/kotlin/at/asitplus/signum/indispensable/pki/SweepPkixCombiningMarkReorderingTest.kt
// (Timing-based. If commonTest timing is too noisy on JS/Native, move it to jvmTest unchanged.)
package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.pki.X500AttributeTypeAndValue
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.comparables.shouldBeLessThan
import io.kotest.matchers.shouldBe
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.measureTime

/**
 * RDN matching (RelativeDistinguishedName.equals/hashCode, hence Name, TbsCertificate, Certificate and
 * TrustAnchor.matchesCertificate) prepares every text value with LdapStringPrep, which runs NfkcCasefold.nfc. Its
 * canonicalOrder (NfkcCasefold.kt:63-72) is a bubble sort over each run of non-starters: a run of n marks of class 230
 * followed by n marks of class 220 costs n² swaps. An 80 KB UTF8String attribute value costs ~14 s on the JVM.
 */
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

private class SweepPkixAttributeType(val description: String, val oid: String)

val SweepPkixCombiningMarkReorderingTest by matrixSuite {

    "Combining marks in a different order still make RDNs match" {
        utf8Rdn("2.5.4.3", "a$ACUTE$GRAVE_BELOW") shouldBe utf8Rdn("2.5.4.3", "a$GRAVE_BELOW$ACUTE")
    }

    "Preparing a value with a long run of combining marks takes linear time" - {
        data(
            "attribute type",
            listOf(SweepPkixAttributeType("commonName", "2.5.4.3"), SweepPkixAttributeType("an attribute type no provider knows", "1.2.3.4")),
            nameFn = { it.description },
        ) test { type ->
            repeat(3) { hashTime(type.oid, 1_000).also { } } // warm up
            val baseline = hashTime(type.oid, 1_000)   //  ~8 KB of UTF-8
            val amplified = hashTime(type.oid, 16_000) // ~64 KB of UTF-8: 16x the input
            // Linear work grows 16x; today's bubble sort grows 256x (~9 s on the JVM for the large case).
            amplified shouldBeLessThan baseline * 40 + 500.milliseconds
        }
    }
}
