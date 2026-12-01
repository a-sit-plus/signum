package at.asitplus.signum.indispensable.pki

import at.asitplus.signum.indispensable.pki.attributes.CommonName
import at.asitplus.signum.indispensable.pki.attributes.Organization
import at.asitplus.signum.indispensable.pki.attributes.commonNames
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe

val CommonNamesTest by testSuite {
    test("A name without common name yields an empty list") {
        Name(listOf(RelativeDistinguishedName(Organization("Example")))).commonNames shouldBe emptyList()
        Name.EMPTY.commonNames shouldBe emptyList()
    }

    test("A single common name is returned") {
        val name = Name(listOf(
            RelativeDistinguishedName(Organization("Example")),
            RelativeDistinguishedName(CommonName("www.example.com")),
        ))
        name.commonNames.map { it.text } shouldBe listOf("www.example.com")
    }

    test("Common names across several RDNs are returned in encoding order") {
        val name = Name(listOf(
            RelativeDistinguishedName(CommonName("first")),
            RelativeDistinguishedName(Organization("Example")),
            RelativeDistinguishedName(CommonName("second")),
        ))
        name.commonNames.map { it.text } shouldBe listOf("first", "second")
    }

    test("Common names inside multi-valued RDNs are returned") {
        val name = Name(listOf(
            RelativeDistinguishedName(setOf(Organization("Example"), CommonName("multi"))),
            RelativeDistinguishedName(CommonName("single")),
        ))
        name.commonNames.map { it.text }.toSet() shouldBe setOf("multi", "single")
        name.commonNames.size shouldBe 2
    }
}
