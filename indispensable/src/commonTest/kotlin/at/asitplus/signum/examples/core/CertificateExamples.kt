package at.asitplus.signum.examples.core

import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificationRequest
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.verifier
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import kotlin.time.Instant

val CertificateExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {

    "The example certificate" - {
        "exposes its subject, validity end, public key and signature algorithm" {
            // --8<-- [start:core-cert-parse]
        /* (1)! */ val certificate = Certificate.fromAsn1(CoreExampleFixtures.certificatePem)
            val tbs = certificate.tbsCertificate
            val subject = tbs.subjectName
            val validUntil = tbs.validUntil
            val publicKey = certificate.publicKey
            val algorithm = certificate.signatureAlgorithm
            // --8<-- [end:core-cert-parse]
            subject.toRfc4514String() shouldBe "CN=Signum Docs Example"
            validUntil shouldBe Instant.parse("2126-11-13T13:38:28Z")
            publicKey shouldBe PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem)
            algorithm shouldBe EcdsaAlgorithm.withSHA384
        }
        "has the serial number 4711" {
            Certificate.fromAsn1(CoreExampleFixtures.certificatePem).tbsCertificate.serialNumber.toString() shouldBe "4711"
        }
        "verifies with its own public key" {
            val certificate = Certificate.fromAsn1(CoreExampleFixtures.certificatePem)
            // --8<-- [start:core-cert-signature-check]
        /* (1)! */ Signum.installSupreme()
        /* (2)! */ val verifier = certificate.verifier()
        /* (3)! */ val result = verifier.verify(certificate)
            // --8<-- [end:core-cert-signature-check]
            result shouldBe SignatureVerifier.Success
        }
    }

    "The example CSR" - {
        "exposes its subject, public key and signature algorithm" {
            // --8<-- [start:core-csr-parse]
        /* (1)! */ val csr = CertificationRequest.fromAsn1(CoreExampleFixtures.csrPem)
            val subject = csr.tbsCsr.subjectName
            val publicKey = csr.publicKey
            val algorithm = csr.signatureAlgorithm
            // --8<-- [end:core-csr-parse]
            subject.toRfc4514String() shouldBe "CN=Signum Docs Example"
            publicKey shouldBe PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem)
            algorithm shouldBe EcdsaAlgorithm.withSHA384
        }
        "verifies with its own public key" {
            Signum.installSupreme()
            CertificationRequest.fromAsn1(CoreExampleFixtures.csrPem).verify() shouldBe SignatureVerifier.Success
        }
    }
}
