package at.asitplus.signum.examples.migration

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.pki.CertificationRequest
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.TbsCertificate
import at.asitplus.signum.indispensable.pki.TbsCertificationRequest
import at.asitplus.signum.indispensable.pki.attributes.CommonName
import at.asitplus.signum.indispensable.pki.extn.BasicConstraints
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName
import at.asitplus.signum.indispensable.pki.installPkix
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.supreme.installSupreme
import com.ionspin.kotlin.bignum.integer.BigInteger
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe
import kotlin.time.Instant

val MigrationPkixExamples by testSuite {
    test("create a certificate with the current PKIX model") {
        Signum.installSupreme()
        Signum.installPkix()
        val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1; digest = Digest.SHA256 } }
        val name = Name(listOf(RelativeDistinguishedName(CommonName("Example CA"))))
        // --8<-- [start:migration-cert-create]
        /* (1)! */ val tbs = TbsCertificate(
            serialNumber = BigInteger.ONE,
            signatureAlgorithm = signer.signatureAlgorithm,
            issuerName = name,
            validFrom = Instant.parse("2026-01-01T00:00:00Z"),
            validUntil = Instant.parse("2027-01-01T00:00:00Z"),
            subjectName = name,
            publicKey = signer.publicKey,
        )
        /* (2)! */ val certificate = signer.sign(tbs)
        // --8<-- [end:migration-cert-create]
        certificate.tbsCertificate.serialNumber shouldBe BigInteger.ONE
    }

    test("create a CSR with the extension convenience constructor") {
        Signum.installSupreme()
        Signum.installPkix()
        val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1; digest = Digest.SHA256 } }
        val subject = Name(listOf(RelativeDistinguishedName(CommonName("device.example.com"))))
        // --8<-- [start:migration-csr-create]
        /* (1)! */ val tbs = TbsCertificationRequest(
            subjectName = subject,
            publicKey = signer.publicKey,
            extensions = listOf(BasicConstraints(ca = false)),
        )
        /* (2)! */ val request: CertificationRequest = signer.sign(tbs)
        // --8<-- [end:migration-csr-create]
        request.tbsCsr.subjectName shouldBe subject
    }
}
