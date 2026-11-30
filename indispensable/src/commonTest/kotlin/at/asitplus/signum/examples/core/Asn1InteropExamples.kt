package at.asitplus.signum.examples.core

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.encoding.parse
import at.asitplus.awesn1.serialization.DER
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey.Companion.asPublicKey
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe
import kotlinx.serialization.Serializable
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray

/**
 * Where Signum meets awesn1: Signum semantic types on one side, awesn1 TLV, builder DSL and
 * kotlinx.serialization on the other. Used by `indispensable-asn1.md`.
 */
val Asn1InteropExamples by testSuite {
    val publicKey: PublicKey = ECCurve.SECP_256_R_1.generator.asPublicKey()

    test("Signum object to TLV to DER and back") {
        // --8<-- [start:asn1-seam-tlv]
        val tlv: Asn1Element = publicKey.asn1.toTlv() // (1)!
        val der: ByteArray = tlv.derEncoded // (2)!

        val parsed = Asn1Element.parse(der) // (3)!
        val decoded = PublicKey.fromAsn1(parsed) // (4)!
        // --8<-- [end:asn1-seam-tlv]
        der.contentEquals(publicKey.asn1.toDer()) shouldBe true
        parsed shouldBe tlv
        decoded shouldBe publicKey
        PublicKey.fromAsn1(der) shouldBe publicKey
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

    test("Serializable model with a Signum type through Signum.Der") {
        // --8<-- [start:asn1-seam-kxs]
        @Serializable
        data class KeyAnnouncement(val name: String, val key: SubjectPublicKeyInfo) // (1)!

        val announcement = KeyAnnouncement("signing key", publicKey.asn1.toRepresentation()) // (2)!
        val der = Signum.Der.encodeToByteArray(announcement) // (3)!

        val decoded = Signum.Der.decodeFromByteArray<KeyAnnouncement>(der) // (4)!
        val restored = PublicKey.fromAsn1(decoded.key) // (5)!
        // --8<-- [end:asn1-seam-kxs]
        decoded shouldBe announcement
        restored shouldBe publicKey
        Signum.Der.encodeToByteArray(decoded) shouldBe der
        val limit = Signum.Der.configuration.maxInputLength
        (limit > der.size) shouldBe true
        shouldThrowAny { DER { maxInputLength = 1 }.decodeFromByteArray<KeyAnnouncement>(der) }
    }
}
