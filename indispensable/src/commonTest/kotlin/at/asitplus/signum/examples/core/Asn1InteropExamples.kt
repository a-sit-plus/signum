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
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.string.shouldStartWith
import io.kotest.matchers.shouldBe
import kotlinx.serialization.encodeToByteArray

/**
 * Where Signum meets awesn1: ASN.1 is the source representation Signum ships with. Signum semantic types are
 * converted from and to PEM, DER, TLV and awesn1 wire types via `fromAsn1` and `.asn1`.
 * Used by `migration.md` (Where Signum Meets awesn1).
 */
val Asn1InteropExamples by testSuite {
    val publicKey: PublicKey = ECCurve.SECP_256_R_1.generator.asPublicKey()

    test("PEM-capable type: encode to and decode from every ASN.1 form") {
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
        pem shouldStartWith "-----BEGIN PUBLIC KEY-----"
        tlv.derEncoded.contentEquals(der) shouldBe true
        Asn1Element.parse(der) shouldBe tlv
        Signum.Der.encodeToByteArray(wire).contentEquals(der) shouldBe true
        fromPem shouldBe publicKey
        fromDer shouldBe publicKey
        fromTlv shouldBe publicKey
        fromWire shouldBe publicKey
    }

    test("type without a PEM label: DER, TLV and representation only") {
        // --8<-- [start:asn1-seam-nopem]
        val algorithm = EcdsaAlgorithm.withSHA256

        val der: ByteArray = algorithm.asn1.toDer()
        val tlv: Asn1Element = algorithm.asn1.toTlv()
        /* (1)! */ val wire = algorithm.asn1.toRepresentation()

        /* (2)! */ val decoded = SignatureAlgorithm.fromAsn1(der)
        // --8<-- [end:asn1-seam-nopem]
        tlv.derEncoded.contentEquals(der) shouldBe true
        SignatureAlgorithm.fromAsn1(tlv) shouldBe algorithm
        SignatureAlgorithm.fromAsn1(wire) shouldBe algorithm
        decoded shouldBe algorithm
        (algorithm.asn1 is Asn1EncodingHelpers.Asn1Encoders.WithPEM<*>) shouldBe false
    }
}
