package at.asitplus.signum.indispensable

import at.asitplus.awesn1.toBigInteger
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.pki.X509CertificateExtension
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.pki.CertificateExtension
import at.asitplus.signum.indispensable.pki.ExtensionRequest
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaPublicKey
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import kotlinx.serialization.SerializationException

private class RsaCase(val name: String, val n: BigInteger, val e: BigInteger)

val KeyParameterConstraintsTest by matrixSuite {

    "RSA public keys" - {
        val n = RsaTestKey.publicKey.n.toBigInteger()
        "accept a real key" {
            RsaPublicKey(n, BigInteger(65537)).n.toBigInteger() shouldBe n
        }
        "reject" - {
            listOf(
                RsaCase("an even modulus", n - BigInteger.ONE, BigInteger(65537)),
                RsaCase("an even exponent", n, BigInteger(65536)),
                RsaCase("the exponent 1", n, BigInteger.ONE),
                RsaCase("an exponent not below the modulus", n, n),
            ).asData(nameFn = { it.name }) test { case ->
                shouldThrow<IllegalArgumentException> { RsaPublicKey(case.n, case.e) }
            }
            "a negative modulus" {
                shouldThrow<IllegalArgumentException> { RsaPublicKey(Asn1Integer(-7), Asn1Integer(65537)) }
            }
        }
    }

    "PSS parameters" - {
        "reject a trailer field other than 1" {
            shouldThrow<IllegalArgumentException> {
                RsaAlgorithm.Parameters.PssPadded(Digest.SHA256, trailerField = 2)
            }
        }
        "reject a salt the largest key has no room for" {
            shouldThrow<IllegalArgumentException> {
                RsaAlgorithm.Parameters.PssPadded(
                    Digest.SHA256, saltLength = RsaAlgorithm.Parameters.PssPadded.MAX_SALT_LENGTH + 1u
                )
            }
        }
    }

    "A CSR extension request with two extensions of the same OID is rejected" {
        val oid = ObjectIdentifier("1.3.6.1.4.1.55555.40.1")
        val twice = List(2) { CertificateExtension.fromAsn1(X509CertificateExtension(oid, false, byteArrayOf(5, 0))) }
        shouldThrow<IllegalArgumentException> { ExtensionRequest(twice) }
    }

    "An Android key attestation without certificates is rejected" {
        shouldThrow<SerializationException> { AndroidKeystoreAttestation(emptyList()) }
    }

    "RSA public key PEM" - {
        "decodes the SubjectPublicKeyInfo label" {
            RsaPublicKey.fromAsn1(RsaTestKey.publicKey.asn1.toPem()) shouldBe RsaTestKey.publicKey
        }
        "decodes the PKCS#1 label" {
            RsaPublicKey.fromAsn1(RsaTestKey.publicKey.asn1.pkcs1.toPem()) shouldBe RsaTestKey.publicKey
        }
    }
}
