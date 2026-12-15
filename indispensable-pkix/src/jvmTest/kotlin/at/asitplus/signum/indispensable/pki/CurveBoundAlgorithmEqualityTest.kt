package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.Asn1StructuralException
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.attributes.CommonName
import at.asitplus.signum.indispensable.pki.x500.DNSName
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import kotlin.time.Instant

/**
 * Supreme's ECDSA signers bind their key's curve into their [EcdsaAlgorithm] (as JOSE and COSE identifiers do), while
 * X.509 identifies ECDSA by digest only. Certificates and CSRs must not depend on that difference.
 */
val CurveBoundAlgorithmEqualityTest by matrixSuite {
    Signum.installSupreme()
    Signum.installPkix()

    val name = Name(listOf(RelativeDistinguishedName(CommonName("curve-bound"))))

    suspend fun p256Signer() = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1; digest = Digest.SHA256 } }

    fun tbs(signer: Signer, algorithm: at.asitplus.signum.indispensable.sign.SignatureAlgorithm = signer.signatureAlgorithm) =
        TbsCertificate(
            serialNumber = BigInteger.fromInt(7),
            signatureAlgorithm = algorithm,
            issuerName = name,
            validFrom = Instant.parse("2025-01-01T00:00:00Z"),
            validUntil = Instant.parse("2026-01-01T00:00:00Z"),
            subjectName = name,
            publicKey = signer.publicKey,
        )

    "ECDSA algorithms compare cryptographically irrespective of the required curve" {
        val bound = EcdsaAlgorithm(Digest.SHA256, ECCurve.SECP_256_R_1)
        bound shouldNotBe EcdsaAlgorithm.withSHA256
        bound.equalsCryptographically(EcdsaAlgorithm.withSHA256) shouldBe true
        bound.cryptographicHashCode() shouldBe EcdsaAlgorithm.withSHA256.cryptographicHashCode()
        EcdsaAlgorithm.withSHA256.equalsCryptographically(bound) shouldBe true
        bound.equalsCryptographically(EcdsaAlgorithm(Digest.SHA256, ECCurve.SECP_384_R_1)) shouldBe true
        bound.equalsCryptographically(EcdsaAlgorithm.withSHA384) shouldBe false
        bound.equalsCryptographically(RsaAlgorithm.withSHA256andPKCS1Padding) shouldBe false
        RsaAlgorithm.withSHA256andPKCS1Padding.equalsCryptographically(RsaAlgorithm.withSHA256andPKCS1Padding) shouldBe true
    }

    "A certificate signed by a curve-bound signer equals its decoded form" {
        val signer = p256Signer()
        val signed = signer.sign(tbs(signer))
        val decoded = Certificate.fromAsn1(signed.asn1.toDer())

        decoded.asn1.toDer() shouldBe signed.asn1.toDer()
        decoded shouldBe signed
        signed shouldBe decoded
        decoded.hashCode() shouldBe signed.hashCode()
        decoded.tbsCertificate shouldBe signed.tbsCertificate
        decoded.tbsCertificate.hashCode() shouldBe signed.tbsCertificate.hashCode()
        decoded.signature shouldBe signed.signature
    }

    "A CSR signed by a curve-bound signer equals its decoded form" {
        val signer = p256Signer()
        val signed = signer.sign(TbsCertificationRequest(subjectName = name, publicKey = signer.publicKey, extensions = listOf(SubjectAlternativeName(listOf(DNSName("curve-bound.example"))))))
        val decoded = CertificationRequest.fromAsn1(signed.asn1.toDer())

        decoded shouldBe signed
        signed shouldBe decoded
        decoded.hashCode() shouldBe signed.hashCode()
        signer.makeVerifier().verify(decoded)
    }

    "A curve-bound signer and verifier work with X.509 algorithms and decoded values" {
        val signer = p256Signer()
        // a TbsCertificate built with the X.509 algorithm constant
        val signed = signer.sign(tbs(signer, EcdsaAlgorithm.withSHA256))
        signer.makeVerifier().verify(signed)

        // a decoded TbsCertificate can be signed again, and a decoded certificate verified
        val decoded = Certificate.fromAsn1(signed.asn1.toDer())
        // ECDSA signatures are randomised, so compare the signed contents and check the new signature
        val resigned = signer.sign(decoded.tbsCertificate)
        resigned.tbsCertificate shouldBe decoded.tbsCertificate
        signer.makeVerifier().verify(resigned)
        signer.makeVerifier().verify(decoded)
    }

    "A TbsCertificate requiring a different curve is still rejected" {
        val signer = p256Signer()
        shouldThrow<IllegalArgumentException> {
            signer.sign(tbs(signer, EcdsaAlgorithm(Digest.SHA256, ECCurve.SECP_384_R_1)))
        }
        shouldThrow<IllegalArgumentException> {
            signer.sign(tbs(signer, EcdsaAlgorithm.withSHA384))
        }
    }
}
