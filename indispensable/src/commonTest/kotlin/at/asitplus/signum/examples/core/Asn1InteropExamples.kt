package at.asitplus.signum.examples.core

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.awesn1.encoding.Asn1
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
 * Used by `indispensable-asn1.md`.
 */
val Asn1InteropExamples by testSuite {
    val publicKey: PublicKey = ECCurve.SECP_256_R_1.generator.asPublicKey()

    test("PEM-capable type: encode to and decode from every ASN.1 form") {
        // --8<-- [start:asn1-seam-pem]
        val pem: String = publicKey.asn1.toPem() // (1)!
        val der: ByteArray = publicKey.asn1.toDer() // (2)!
        val tlv: Asn1Element = publicKey.asn1.toTlv() // (3)!
        val wire: SubjectPublicKeyInfo = publicKey.asn1.toRepresentation() // (4)!

        val fromPem = PublicKey.fromAsn1(pem) // (5)!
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
        val wire = algorithm.asn1.toRepresentation() // (1)!

        val decoded = SignatureAlgorithm.fromAsn1(der) // (2)!
        // --8<-- [end:asn1-seam-nopem]
        tlv.derEncoded.contentEquals(der) shouldBe true
        SignatureAlgorithm.fromAsn1(tlv) shouldBe algorithm
        SignatureAlgorithm.fromAsn1(wire) shouldBe algorithm
        decoded shouldBe algorithm
        (algorithm.asn1 is Asn1EncodingHelpers.Asn1Encoders.WithPEM<*>) shouldBe false
    }

    test("awesn1 builder embeds a Signum public key") {
        // --8<-- [start:asn1-seam-builder]
        val keyAnnouncement = Asn1.Sequence {
            +Asn1.Int(1)
            +Asn1.Utf8String("signing key")
            +publicKey.asn1.toTlv() // (1)!
        }
        // --8<-- [end:asn1-seam-builder]
        val children = keyAnnouncement.children
        children.size shouldBe 3
        children[2] shouldBe publicKey.asn1.toTlv()
        PublicKey.fromAsn1(children[2]) shouldBe publicKey
        val reparsed = Asn1Element.parse(keyAnnouncement.derEncoded)
        (reparsed is Asn1Sequence) shouldBe true
        reparsed shouldBe keyAnnouncement
    }
}
