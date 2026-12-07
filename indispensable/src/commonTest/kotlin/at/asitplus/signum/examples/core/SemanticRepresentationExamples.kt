package at.asitplus.signum.examples.core

import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sourceFormat
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf

val SemanticRepresentationExamples by testSuite {

    test("core-semantic-decode-retains-source") {
        val receivedDer = PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem).asn1.toDer()
        // --8<-- [start:core-semantic-decode-retains-source]
        val decoded = PublicKey.fromAsn1(receivedDer)
        /* (1)! */ val format = decoded.sourceFormat
        /* (2)! */ val reEncoded = decoded.asn1.toDer()
        // --8<-- [end:core-semantic-decode-retains-source]
        format shouldBe "SubjectPublicKeyInfo"
        reEncoded shouldBe receivedDer
        decoded.asn1.toPem() shouldBe CoreExampleFixtures.publicKeyPem
    }

    test("core-semantic-construct-no-source") {
        val decoded = PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem).shouldBeInstanceOf<EcdsaPublicKey>()
        // --8<-- [start:core-semantic-construct-no-source]
        val constructed = EcdsaPublicKey(decoded.publicPoint, preferCompressedRepresentation = true)
        /* (1)! */ val before = constructed.sourceFormat
        val encoded = constructed.asn1.toDer()
        /* (2)! */ val after = constructed.sourceFormat
        // --8<-- [end:core-semantic-construct-no-source]
        before shouldBe "<no source>"
        after shouldBe "<no source>"
        decoded.sourceFormat shouldBe "SubjectPublicKeyInfo"
        // encoding a constructed value computes a fresh (here: compressed) encoding
        encoded shouldNotBe decoded.asn1.toDer()
        PublicKey.fromAsn1(encoded).sourceFormat shouldBe "SubjectPublicKeyInfo"
    }

    test("core-semantic-equality") {
        val decoded = PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem).shouldBeInstanceOf<EcdsaPublicKey>()
        val compressedDer = EcdsaPublicKey(decoded.publicPoint, preferCompressedRepresentation = true).asn1.toDer()
        // --8<-- [start:core-semantic-equality]
        val uncompressed = PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem)
        /* (1)! */ val compressed = PublicKey.fromAsn1(compressedDer)
        /* (2)! */ val sameMeaning = uncompressed == compressed
        // --8<-- [end:core-semantic-equality]
        sameMeaning shouldBe true
        uncompressed.hashCode() shouldBe compressed.hashCode()
        uncompressed.asn1.toDer() shouldNotBe compressed.asn1.toDer()
    }

    test("core-semantic-explicit-vs-provider-conversion") {
        val der = PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem).asn1.toDer()
        // --8<-- [start:core-semantic-explicit-vs-provider-conversion]
        /* (1)! */ val explicit = EcdsaPublicKey.fromAsn1(der)
        /* (2)! */ val viaProvider = PublicKey.fromAsn1(der)
        /* (3)! */ val wireModel = viaProvider.asn1.toRepresentation()
        val tlv = viaProvider.asn1.toTlv()
        // --8<-- [end:core-semantic-explicit-vs-provider-conversion]
        viaProvider shouldBe explicit
        PublicKey.fromAsn1(wireModel) shouldBe explicit
        PublicKey.fromAsn1(tlv) shouldBe explicit
        tlv.derEncoded shouldBe der
    }
}
