package at.asitplus.signum.examples.pkix

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.CertificationRequest
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName
import at.asitplus.signum.indispensable.pki.SubjectAlternativeName
import at.asitplus.signum.indispensable.pki.TbsCertificate
import at.asitplus.signum.indispensable.pki.TbsCertificationRequest
import at.asitplus.signum.indispensable.pki.attributes.CommonName
import at.asitplus.signum.indispensable.pki.attributes.Organization
import at.asitplus.signum.indispensable.pki.extn.BasicConstraints
import at.asitplus.signum.indispensable.pki.extn.KeyUsage
import at.asitplus.signum.indispensable.pki.extn.UsageBit
import at.asitplus.signum.indispensable.pki.findExtension
import at.asitplus.signum.indispensable.pki.installPkix
import at.asitplus.signum.indispensable.pki.x500.DNSName
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupreme
import com.ionspin.kotlin.bignum.integer.BigInteger
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe
import kotlin.time.Instant

/** E2: a client creates a CSR with a requested SAN, a backend verifies it and issues a certificate (no attestation). */
val CsrIssuanceExample by testSuite {
    test("A CSR with an extension request is verified and its SAN is copied into a certificate") {
        Signum.installSupreme()
        Signum.installPkix()

        // --8<-- [start:pkix-csr-create]
        /* (1)! */ val clientSigner = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1; digest = Digest.SHA256 } }

        /* (2)! */ val csr = clientSigner.sign(
            TbsCertificationRequest(
                subjectName = Name(listOf(RelativeDistinguishedName(CommonName("device-4711.example.com")))),
                /* (3)! */ publicKey = clientSigner.publicKey,
                /* (4)! */ extensions = listOf(
                    SubjectAlternativeName(listOf(DNSName("device-4711.example.com"), DNSName("device.example.com")))
                ),
            )
        )
        /* (5)! */ val csrPem = csr.asn1.toPem()
        // --8<-- [end:pkix-csr-create]
        csrPem.lines().first() shouldBe "-----BEGIN CERTIFICATE REQUEST-----"

        // --8<-- [start:pkix-csr-issue]
        /* (1)! */ val received = CertificationRequest.fromAsn1(csrPem)
        /* (2)! */ received.verify()

        /* (3)! */ val requestedSan = received.tbsCsr.extensions.filterIsInstance<SubjectAlternativeName>().single()

        /* (4)! */ val caSigner = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1; digest = Digest.SHA256 } }
        val caName = Name(listOf(
            RelativeDistinguishedName(Organization("Example PKI")),
            RelativeDistinguishedName(CommonName("Example Device CA")),
        ))

        /* (5)! */ val certificate = caSigner.sign(
            TbsCertificate(
                serialNumber = BigInteger.fromInt(42),
                signatureAlgorithm = caSigner.signatureAlgorithm,
                issuerName = caName,
                validFrom = Instant.parse("2025-01-01T00:00:00Z"),
                validUntil = Instant.parse("2026-01-01T00:00:00Z"),
                /* (6)! */ subjectName = received.tbsCsr.subjectName,
                /* (7)! */ publicKey = received.publicKey,
                extensions = listOf(
                    BasicConstraints(ca = false),
                    KeyUsage(UsageBit.DIGITAL_SIGNATURE),
                    /* (8)! */ SubjectAlternativeName(requestedSan.generalNames),
                ),
            )
        )
        // --8<-- [end:pkix-csr-issue]
        received.publicKey shouldBe clientSigner.publicKey
        received.tbsCsr.subjectName shouldBe csr.tbsCsr.subjectName
        requestedSan.generalNames shouldBe listOf(DNSName("device-4711.example.com"), DNSName("device.example.com"))
        certificate.tbsCertificate.subjectName shouldBe csr.tbsCsr.subjectName
        certificate.publicKey shouldBe clientSigner.publicKey
        certificate.findExtension<SubjectAlternativeName>()?.generalNames shouldBe requestedSan.generalNames
        caSigner.makeVerifier().verify(certificate)

        // a CSR whose signature was made by a different key is rejected
        val forged = CertificationRequest(
            tbsCsr = csr.tbsCsr,
            signatureAlgorithm = caSigner.signatureAlgorithm,
            signatureValue = caSigner.sign(csr.tbsCsr.asn1.toDer()).signature,
        )
        shouldThrowAny { forged.verify() }
    }
}
