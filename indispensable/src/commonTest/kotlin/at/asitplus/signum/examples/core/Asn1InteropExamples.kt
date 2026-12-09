package at.asitplus.signum.examples.core

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.awesn1.encoding.parse
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.Asn1EncodingHelpers
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey.Companion.asPublicKey
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.string.shouldStartWith
import io.kotest.matchers.shouldBe
import kotlinx.serialization.encodeToByteArray

/**
 * Where Signum meets awesn1: ASN.1 is the source representation Signum ships with. Signum semantic types are
 * converted from and to PEM, DER, TLV and awesn1 wire types via `fromAsn1` and `.asn1`.
 * Used by `migration.md` (Where Signum Meets awesn1).
 */
val Asn1InteropExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    val publicKey: PublicKey = ECCurve.SECP_384_R_1.generator.asPublicKey()

    "A public key, which has a PEM label" - {
        "decodes from PEM, DER, TLV and its wire model to itself" {
            // --8<-- [start:asn1-seam-pem]
        /* (1)! */ val pem: String = publicKey.asn1.toPem()
        /* (2)! */ val der: ByteArray = publicKey.asn1.toDer()
        /* (3)! */ val tlv: Asn1Element = publicKey.asn1.toTlv()
        /* (4)! */ val wire: SubjectPublicKeyInfo = publicKey.asn1.toRepresentation()

        /* (5)! */ val fromPem = PublicKey.fromAsn1(pem)
            val fromDer = PublicKey.fromAsn1(der)
            val fromTlv = PublicKey.fromAsn1(tlv)
            val fromWire = PublicKey.fromAsn1(wire)
            // --8<-- [end:asn1-seam-pem]
            fromPem shouldBe publicKey
            fromDer shouldBe publicKey
            fromTlv shouldBe publicKey
            fromWire shouldBe publicKey
        }
        "encodes as a PEM public key" {
            publicKey.asn1.toPem() shouldStartWith "-----BEGIN PUBLIC KEY-----"
        }
        "encodes as a TLV whose DER is its DER encoding" {
            publicKey.asn1.toTlv().derEncoded.contentEquals(publicKey.asn1.toDer()) shouldBe true
        }
        "parses from its DER encoding into its TLV" {
            Asn1Element.parse(publicKey.asn1.toDer()) shouldBe publicKey.asn1.toTlv()
        }
        "encodes its wire model to its DER encoding" {
            val wire: SubjectPublicKeyInfo = publicKey.asn1.toRepresentation()
            Signum.Der.encodeToByteArray(wire).contentEquals(publicKey.asn1.toDer()) shouldBe true
        }
    }

    "A signature algorithm, which has no PEM label" - {
        "decodes from DER, TLV and its wire model to itself" {
            // --8<-- [start:asn1-seam-nopem]
            val algorithm = EcdsaAlgorithm.withSHA384

            val der: ByteArray = algorithm.asn1.toDer()
            val tlv: Asn1Element = algorithm.asn1.toTlv()
        /* (1)! */ val wire = algorithm.asn1.toRepresentation()

        /* (2)! */ val decoded = SignatureAlgorithm.fromAsn1(der)
            // --8<-- [end:asn1-seam-nopem]
            SignatureAlgorithm.fromAsn1(tlv) shouldBe algorithm
            SignatureAlgorithm.fromAsn1(wire) shouldBe algorithm
            decoded shouldBe algorithm
        }
        "encodes as a TLV whose DER is its DER encoding" {
            val algorithm = EcdsaAlgorithm.withSHA384
            algorithm.asn1.toTlv().derEncoded.contentEquals(algorithm.asn1.toDer()) shouldBe true
        }
        "has no PEM encoder" {
            (EcdsaAlgorithm.withSHA384.asn1 is Asn1EncodingHelpers.Asn1Encoders.WithPEM<*>) shouldBe false
        }
    }
}
