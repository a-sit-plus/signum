package at.asitplus.signum.examples.migration

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificationRequest
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName
import at.asitplus.signum.indispensable.pki.TbsCertificate
import at.asitplus.signum.indispensable.pki.TbsCertificationRequest
import at.asitplus.signum.indispensable.pki.attributes.CommonName
import at.asitplus.signum.indispensable.pki.attributes.Country
import at.asitplus.signum.indispensable.pki.attributes.Organization
import at.asitplus.signum.indispensable.pki.attributes.commonNames
import at.asitplus.signum.indispensable.pki.extn.BasicConstraints
import at.asitplus.signum.indispensable.pki.findExtension
import at.asitplus.signum.indispensable.pki.installPkix
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.supreme.installSupreme
import com.ionspin.kotlin.bignum.integer.BigInteger
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import kotlin.time.Instant

/*
 * Current counterparts of the legacy PKIX examples (`docs/migration-legacy/.../pkix/LegacyPkixExamples.kt`),
 * used by `migration.md`. Same data, same structure.
 */

private val certificatePem = """
    -----BEGIN CERTIFICATE-----
    MIIBYDCCAQagAwIBAgICEmcwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTU2lnbnVt
    IERvY3MgRXhhbXBsZTAgFw0yNjExMzAyMDE3MzNaGA8yMTI2MTEwNjIwMTczM1ow
    HjEcMBoGA1UEAwwTU2lnbnVtIERvY3MgRXhhbXBsZTBZMBMGByqGSM49AgEGCCqG
    SM49AwEHA0IABII8l2WHBLHMupVWiyWpOiB15X/dx9H+j4x/402fzQPsuns5mZpw
    9R68jMGMawaY2WNyow1M7M+VEtMei2AhKTWjMjAwMB0GA1UdDgQWBBS9P9l8ukrG
    jqVG8q6zSI5nB8gjijAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUC
    IEYaUTt3AFEWHqbjOefASqnWLtm6jljwfC5F9VEurROAAiEA7xRzWjl00X1+iupv
    8gYoE/AzAPsT0ZYe5VkkUx9pM1g=
    -----END CERTIFICATE-----
""".trimIndent()

val MigrationPkixExamples by testSuite {
    Signum.installSupreme()
    Signum.installPkix()

    test("create a certificate with the current PKIX model") {
        val signer = Signer.Ephemeral { ec { } }
        // --8<-- [start:migration-cert-create]
        /* (1)! */ val name = Name(listOf(
            RelativeDistinguishedName(CommonName("Example CA")),
        ))
        /* (2)! */ val tbs = TbsCertificate(
            serialNumber = BigInteger.ONE,
            signatureAlgorithm = EcdsaAlgorithm.withSHA256,
            issuerName = name,
            validFrom = Instant.parse("2026-01-01T00:00:00Z"),
            validUntil = Instant.parse("2027-01-01T00:00:00Z"),
            subjectName = name,
            publicKey = signer.publicKey,
        )
        /* (3)! */ val certificate: Certificate = signer.sign(tbs)
        // --8<-- [end:migration-cert-create]
        certificate.tbsCertificate.serialNumber shouldBe BigInteger.ONE
        certificate.tbsCertificate.subjectName shouldBe name
    }

    test("create a CSR with a typed extension") {
        val signer = Signer.Ephemeral { ec { } }
        // --8<-- [start:migration-csr-create]
        /* (1)! */ val subject = Name(listOf(
            RelativeDistinguishedName(CommonName("device.example.com")),
        ))
        /* (2)! */ val tbs = TbsCertificationRequest(
            subjectName = subject,
            publicKey = signer.publicKey,
            extensions = listOf(
                BasicConstraints(ca = false),
            ),
        )
        /* (3)! */ val request: CertificationRequest = signer.sign(tbs)
        // --8<-- [end:migration-csr-create]
        request.tbsCsr.subjectName shouldBe subject
        request.tbsCsr.extensions shouldBe listOf(BasicConstraints(ca = false))
    }

    test("look up a typed extension") {
        // --8<-- [start:migration-cert-extensions]
        /* (1)! */ val certificate = Certificate.fromAsn1(certificatePem)
        /* (2)! */ val basicConstraints = certificate.findExtension<BasicConstraints>()
        // --8<-- [end:migration-cert-extensions]
        basicConstraints shouldNotBe null
        basicConstraints?.ca shouldBe true
    }

    test("distinguished names") {
        // --8<-- [start:migration-names]
        /* (1)! */ val name = Name(listOf(
            RelativeDistinguishedName(Country("AT")),
            RelativeDistinguishedName(Organization("Example PKI")),
            RelativeDistinguishedName(CommonName("Example Issuing CA")),
        ))
        /* (2)! */ val commonName = name.commonNames.single()
        // --8<-- [end:migration-names]
        commonName.text shouldBe "Example Issuing CA"
        name shouldBe Name.fromString("CN=Example Issuing CA,O=Example PKI,C=AT")
    }
}
