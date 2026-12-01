package at.asitplus.signum.examples.core

import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificationRequest
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.verifier
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupreme
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe
import kotlin.time.Instant

val CertificateExamples by testSuite {

    test("core-cert-parse") {
        // --8<-- [start:core-cert-parse]
        val certificate = Certificate.fromAsn1(CoreExampleFixtures.certificatePem) /* (1)! */
        val tbs = certificate.tbsCertificate
        val subject = tbs.subjectName
        val validUntil = tbs.validUntil
        val publicKey = certificate.publicKey
        val algorithm = certificate.signatureAlgorithm
        val selfIssued = certificate.isSelfIssued
        // --8<-- [end:core-cert-parse]
        subject.toRfc2253String() shouldBe "CN=Signum Docs Example"
        validUntil shouldBe Instant.parse("2126-11-06T20:17:33Z")
        publicKey shouldBe PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem)
        algorithm shouldBe SignatureAlgorithm.ECDSAwithSHA256
        selfIssued shouldBe true
        tbs.serialNumber.toString() shouldBe "4711"
    }

    test("core-cert-signature-check") {
        val certificate = Certificate.fromAsn1(CoreExampleFixtures.certificatePem)
        // --8<-- [start:core-cert-signature-check]
        Signum.installSupreme() /* (1)! */
        val verifier = certificate.verifier() /* (2)! */
        val result = verifier.verify(certificate) /* (3)! */
        // --8<-- [end:core-cert-signature-check]
        result shouldBe SignatureVerifier.Success
    }

    test("core-csr-parse") {
        // --8<-- [start:core-csr-parse]
        val csr = CertificationRequest.fromAsn1(CoreExampleFixtures.csrPem) /* (1)! */
        val subject = csr.tbsCsr.subjectName
        val publicKey = csr.publicKey
        val algorithm = csr.signatureAlgorithm
        // --8<-- [end:core-csr-parse]
        subject.toRfc2253String() shouldBe "CN=Signum Docs Example"
        publicKey shouldBe PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem)
        algorithm shouldBe SignatureAlgorithm.ECDSAwithSHA256
        Signum.installSupreme()
        csr.verify() shouldBe SignatureVerifier.Success
    }
}
