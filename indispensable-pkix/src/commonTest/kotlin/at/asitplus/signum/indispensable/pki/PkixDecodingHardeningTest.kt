@file:OptIn(at.asitplus.signum.SignumInternals::class)

package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.crypto.pki.X509CertificateExtension
import at.asitplus.awesn1.subjectAltName_2_5_29_17
import at.asitplus.awesn1.KnownOIDs
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.extn.KeyUsage
import at.asitplus.signum.indispensable.pki.extn.UsageBit
import at.asitplus.signum.indispensable.pki.x500.DNSName
import at.asitplus.signum.indispensable.pki.x500.IPAddressName
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf

private class Encoding(val name: String, val hex: String)

private fun extension(oid: at.asitplus.awesn1.ObjectIdentifier, hex: String) =
    CertificateExtension.fromAsn1(X509CertificateExtension(oid, true, hex.hexToByteArray()))

val PkixDecodingHardeningTest by matrixSuite {

    "keyUsage" - {
        "a canonical BIT STRING decodes to its usages" {
            extension(KeyUsage.oid, "030205a0").shouldBeInstanceOf<KeyUsage>().keyUsage shouldBe
                setOf(UsageBit.DIGITAL_SIGNATURE, UsageBit.KEY_ENCIPHERMENT)
        }
        "a BIT STRING whose padding could carry usages stays Unknown" - {
            listOf(
                Encoding("an unused-bits octet above 7", "030208ff"),
                Encoding("non-zero padding bits", "030201ff"),
                Encoding("unused bits in an empty string", "030101"),
            ).asData(nameFn = { it.name }) test { encoding ->
                extension(KeyUsage.oid, encoding.hex).shouldBeInstanceOf<CertificateExtension.Unknown>()
            }
        }
    }

    "DNS names" - {
        "are accepted beyond RFC 1034's label limit, which production certificates exceed" {
            DNSName("a".repeat(64) + ".example.com").value.length shouldBe 76
        }
        "are rejected" - {
            listOf(
                "a label above 255 characters" to "a".repeat(256) + ".example.com",
                "a name above 2048 characters" to List(1025) { "a" }.joinToString("."),
                "an IPv4 address" to "192.0.2.1",
            ).asData(nameFn = { it.first }) test { (_, name) ->
                shouldThrow<Asn1Exception> { DNSName(name) }
            }
        }
    }

    "An iPAddress in a subjectAltName" - {
        "is accepted as a plain address" {
            extension(KnownOIDs.subjectAltName_2_5_29_17, "300687040a000001")
                .shouldBeInstanceOf<SubjectAlternativeName>()
        }
        "with a mask stays Unknown on decoding" {
            extension(KnownOIDs.subjectAltName_2_5_29_17, "300a87080a000000ff000000")
                .shouldBeInstanceOf<CertificateExtension.Unknown>()
        }
        "with a mask is rejected on construction" {
            shouldThrow<IllegalArgumentException> { SubjectAlternativeName(listOf(IPAddressName.fromString("10.0.0.0/8"))) }
        }
    }
}
