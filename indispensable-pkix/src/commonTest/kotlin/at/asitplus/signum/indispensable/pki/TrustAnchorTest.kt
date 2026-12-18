@file:OptIn(at.asitplus.signum.SignumInternals::class)

package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.crypto.pki.X509CertificateExtension
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.extn.GeneralSubtree
import at.asitplus.signum.indispensable.pki.extn.GeneralSubtrees
import at.asitplus.signum.indispensable.pki.extn.NameConstraints
import at.asitplus.signum.indispensable.pki.x500.DNSName
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey.Companion.asPublicKey
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlin.time.Instant

private fun anchorWith(vararg extensions: CertificateExtension) = TrustAnchor.Certificate(
    Certificate(
        TbsCertificate(
            serialNumber = BigInteger.ONE, signatureAlgorithm = EcdsaAlgorithm.withSHA256,
            issuerName = Name.EMPTY, validFrom = Instant.fromEpochSeconds(0), validUntil = Instant.fromEpochSeconds(1),
            subjectName = Name.EMPTY, publicKey = ECCurve.SECP_256_R_1.generator.asPublicKey(),
            extensions = extensions.toList(),
        ),
        EcdsaSignature.fromRS(BigInteger.ONE, BigInteger.ONE),
    )
)

val TrustAnchorTest by matrixSuite {
    "A certificate anchor" - {
        "without name constraints has none" { anchorWith().nameConstraints.shouldBeNull() }
        "exposes the name constraints of its certificate" {
            val constraints = NameConstraints(GeneralSubtrees(listOf(GeneralSubtree(DNSName("example.com")))))
            anchorWith(constraints).nameConstraints shouldBe constraints
        }
        "with malformed name constraints" - {
            val malformed = CertificateExtension.fromAsn1(
                X509CertificateExtension(NameConstraints.oid, true, "3003020100".hexToByteArray())
            )
            "decodes them to an unknown extension" { malformed.shouldBeInstanceOf<CertificateExtension.Unknown>() }
            "is rejected instead of being trusted without limits" {
                shouldThrow<UnsupportedCryptoException> { anchorWith(malformed) }.cause.shouldNotBeNull()
            }
        }
    }
}
