package at.asitplus.signum.legacy.pkix

import at.asitplus.signum.indispensable.X509SignatureAlgorithm
import at.asitplus.signum.indispensable.asn1.Asn1EncapsulatingOctetString
import at.asitplus.signum.indispensable.asn1.Asn1String
import at.asitplus.signum.indispensable.asn1.Asn1Time
import at.asitplus.signum.indispensable.asn1.ObjectIdentifier
import at.asitplus.signum.indispensable.asn1.encoding.Asn1
import at.asitplus.signum.indispensable.pki.AttributeTypeAndValue
import at.asitplus.signum.indispensable.pki.Pkcs10CertificationRequest
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName
import at.asitplus.signum.indispensable.pki.TbsCertificate
import at.asitplus.signum.indispensable.pki.TbsCertificationRequest
import at.asitplus.signum.indispensable.pki.X509Certificate
import at.asitplus.signum.indispensable.pki.X509CertificateExtension
import at.asitplus.signum.supreme.sign.Signer
import at.asitplus.signum.supreme.sign
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import kotlin.test.Test
import kotlinx.coroutines.test.runTest
import kotlin.time.Instant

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

class LegacyPkixExamples {
    @Test
    fun legacyCertificateSigning() = runTest {
        val signer = Signer.Ephemeral { ec { } }.getOrThrow()
        // --8<-- [start:legacy-cert-create]
        /* (1)! */ val name = listOf(
            RelativeDistinguishedName(AttributeTypeAndValue.CommonName(Asn1String.UTF8("Example CA"))),
        )
        /* (2)! */ val tbs = TbsCertificate(
            serialNumber = byteArrayOf(1),
            signatureAlgorithm = X509SignatureAlgorithm.ES256,
            issuerName = name,
            validFrom = Asn1Time(Instant.parse("2026-01-01T00:00:00Z")),
            validUntil = Asn1Time(Instant.parse("2027-01-01T00:00:00Z")),
            subjectName = name,
            publicKey = signer.publicKey,
        )
        /* (3)! */ val certificate: X509Certificate = signer.sign(tbs).getOrThrow()
        // --8<-- [end:legacy-cert-create]
        certificate.tbsCertificate.serialNumber shouldBe byteArrayOf(1)
        certificate.tbsCertificate.subjectName shouldBe name
    }

    @Test
    fun legacyCertificationRequestSigning() = runTest {
        val signer = Signer.Ephemeral { ec { } }.getOrThrow()
        // --8<-- [start:legacy-csr-create]
        /* (1)! */ val subject = listOf(
            RelativeDistinguishedName(AttributeTypeAndValue.CommonName(Asn1String.UTF8("device.example.com"))),
        )
        /* (2)! */ val tbs = TbsCertificationRequest(
            subjectName = subject,
            publicKey = signer.publicKey,
            extensions = listOf(
                X509CertificateExtension(
                    oid = ObjectIdentifier("2.5.29.19"),
                    critical = true,
                    value = Asn1EncapsulatingOctetString(listOf(Asn1.Sequence { })),
                ),
            ),
        )
        /* (3)! */ val request: Pkcs10CertificationRequest = signer.sign(tbs).getOrThrow()
        // --8<-- [end:legacy-csr-create]
        request.tbsCsr.subjectName shouldBe subject
        request.tbsCsr.attributes.size shouldBe 1
    }

    @Test
    fun legacyExtensionsWereLookedUpAsRawOidValues() {
        // --8<-- [start:legacy-cert-extensions]
        /* (1)! */ val certificate = X509Certificate.decodeFromPem(certificatePem).getOrThrow()
        /* (2)! */ val basicConstraints = certificate.tbsCertificate.extensions
            ?.firstOrNull { it.oid == ObjectIdentifier("2.5.29.19") }
        // --8<-- [end:legacy-cert-extensions]
        basicConstraints shouldNotBe null
    }

    @Test
    fun legacyDistinguishedNamesWereListsOfRdns() {
        // --8<-- [start:legacy-names]
        /* (1)! */ val name = listOf(
            RelativeDistinguishedName(AttributeTypeAndValue.Country(Asn1String.Printable("AT"))),
            RelativeDistinguishedName(AttributeTypeAndValue.Organization(Asn1String.UTF8("Example PKI"))),
            RelativeDistinguishedName(AttributeTypeAndValue.CommonName(Asn1String.UTF8("Example Issuing CA"))),
        )
        /* (2)! */ val commonName = name.flatMap { it.attrsAndValues }
            .filterIsInstance<AttributeTypeAndValue.CommonName>()
            .single()
        // --8<-- [end:legacy-names]
        commonName shouldBe AttributeTypeAndValue.CommonName(Asn1String.UTF8("Example Issuing CA"))
    }
}
