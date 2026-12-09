package at.asitplus.signum.examples.pkix

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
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
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe
import kotlin.time.Instant

private suspend fun p384Signer() = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1; digest = Digest.SHA384 } }

/** The client side of the example: its signer, the CSR and its PEM. */
private class ClientRequest(val clientSigner: Signer, val csr: CertificationRequest, val csrPem: String)

private suspend fun clientRequest(): ClientRequest {
    val clientSigner = p384Signer()
    val csr = clientSigner.sign(
        TbsCertificationRequest(
            subjectName = Name(listOf(RelativeDistinguishedName(CommonName("device-4711.example.com")))),
            publicKey = clientSigner.publicKey,
            extensions = listOf(
                SubjectAlternativeName(listOf(DNSName("device-4711.example.com"), DNSName("device.example.com")))
            ),
        )
    )
    return ClientRequest(clientSigner, csr, csr.asn1.toPem())
}

/** The backend side of the example: the received CSR, the CA signer and the certificate issued from the CSR. */
private class Issuance(val received: CertificationRequest, val caSigner: Signer, val certificate: Certificate)

private suspend fun issue(csrPem: String): Issuance {
    val received = CertificationRequest.fromAsn1(csrPem)
    received.verify() shouldBe SignatureVerifier.Success
    val caSigner = p384Signer()
    val certificate = caSigner.sign(
        TbsCertificate(
            serialNumber = BigInteger.fromInt(42),
            signatureAlgorithm = caSigner.signatureAlgorithm,
            issuerName = Name(listOf(
                RelativeDistinguishedName(Organization("Example PKI")),
                RelativeDistinguishedName(CommonName("Example Device CA")),
            )),
            validFrom = Instant.parse("2025-01-01T00:00:00Z"),
            validUntil = Instant.parse("2026-01-01T00:00:00Z"),
            subjectName = received.tbsCsr.subjectName,
            publicKey = received.publicKey,
            extensions = listOf(
                BasicConstraints(ca = false),
                KeyUsage(UsageBit.DIGITAL_SIGNATURE),
                SubjectAlternativeName(received.tbsCsr.extensions.filterIsInstance<SubjectAlternativeName>().single().generalNames),
            ),
        )
    )
    return Issuance(received, caSigner, certificate)
}

/** E2: a client creates a CSR with a requested SAN, a backend verifies it and issues a certificate (no attestation). */
val CsrIssuanceExample by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installSupreme()
    Signum.installPkix()

    "A CSR with a requested SAN" - {
        "is written as PEM" {
            // --8<-- [start:pkix-csr-create]
        /* (1)! */ val clientSigner = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1; digest = Digest.SHA384 } }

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
        }
        "is received with the client's public key" {
            val client = clientRequest()
            issue(client.csrPem).received.publicKey shouldBe client.clientSigner.publicKey
        }
        "is received with the client's subject name" {
            val client = clientRequest()
            issue(client.csrPem).received.tbsCsr.subjectName shouldBe client.csr.tbsCsr.subjectName
        }
        "is received with the requested host names" {
            issue(clientRequest().csrPem).received.tbsCsr.extensions.filterIsInstance<SubjectAlternativeName>()
                .single().generalNames shouldBe listOf(DNSName("device-4711.example.com"), DNSName("device.example.com"))
        }
        "is rejected when its signature was made by a different key" {
            val csr = clientRequest().csr
            val otherSigner = p384Signer()
            val forged = CertificationRequest(
                tbsCsr = csr.tbsCsr,
                signatureAlgorithm = otherSigner.signatureAlgorithm,
                signatureValue = otherSigner.sign(csr.tbsCsr.asn1.toDer()).signature,
            )
            shouldThrowAny { forged.verify() }
        }
    }

    "A certificate issued from the received CSR" - {
        "carries the SAN the CSR requested" {
            val csrPem = clientRequest().csrPem

            // --8<-- [start:pkix-csr-issue]
        /* (1)! */ val received = CertificationRequest.fromAsn1(csrPem)
        /* (2)! */ received.verify()

        /* (3)! */ val requestedSan = received.tbsCsr.extensions.filterIsInstance<SubjectAlternativeName>().single()

        /* (4)! */ val caSigner = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1; digest = Digest.SHA384 } }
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
            certificate.findExtension<SubjectAlternativeName>()?.generalNames shouldBe requestedSan.generalNames
        }
        "is issued to the subject of the CSR" {
            val client = clientRequest()
            issue(client.csrPem).certificate.tbsCertificate.subjectName shouldBe client.csr.tbsCsr.subjectName
        }
        "certifies the client's public key" {
            val client = clientRequest()
            issue(client.csrPem).certificate.publicKey shouldBe client.clientSigner.publicKey
        }
        "is signed by the CA key" {
            val issuance = issue(clientRequest().csrPem)
            issuance.caSigner.makeVerifier().verify(issuance.certificate)
        }
    }
}
