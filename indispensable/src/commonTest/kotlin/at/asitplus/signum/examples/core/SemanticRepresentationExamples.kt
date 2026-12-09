package at.asitplus.signum.examples.core

import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sourceFormat
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf

/** The example public key, decoded from PEM. */
private fun decodedEcKey(): EcdsaPublicKey =
    PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem).shouldBeInstanceOf<EcdsaPublicKey>()

/** The DER encoding of the example public key, built without a source, preferring the compressed point. */
private fun compressedDer(): ByteArray =
    EcdsaPublicKey(decodedEcKey().publicPoint, preferCompressedRepresentation = true).asn1.toDer()

val SemanticRepresentationExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {

    "A public key decoded from DER" - {
        "remembers its source format and re-encodes to the received DER" {
            val receivedDer = PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem).asn1.toDer()
            // --8<-- [start:core-semantic-decode-retains-source]
            val decoded = PublicKey.fromAsn1(receivedDer)
        /* (1)! */ val format = decoded.sourceFormat
        /* (2)! */ val reEncoded = decoded.asn1.toDer()
            // --8<-- [end:core-semantic-decode-retains-source]
            format shouldBe "SubjectPublicKeyInfo"
            reEncoded shouldBe receivedDer
        }
        "re-encodes to the PEM it was first decoded from" {
            val receivedDer = PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem).asn1.toDer()
            PublicKey.fromAsn1(receivedDer).asn1.toPem() shouldBe CoreExampleFixtures.publicKeyPem
        }
    }

    "A constructed public key" - {
        "has no source, even after computing a fresh compressed encoding" {
            val decoded = decodedEcKey()
            // --8<-- [start:core-semantic-construct-no-source]
            val constructed = EcdsaPublicKey(decoded.publicPoint, preferCompressedRepresentation = true)
        /* (1)! */ val before = constructed.sourceFormat
            val encoded = constructed.asn1.toDer()
        /* (2)! */ val after = constructed.sourceFormat
            // --8<-- [end:core-semantic-construct-no-source]
            before shouldBe "<no source>"
            after shouldBe "<no source>"
            // encoding a constructed value computes a fresh (here: compressed) encoding
            encoded shouldNotBe decoded.asn1.toDer()
        }
        "leaves the decoded key it was built from with its source format" {
            val decoded = decodedEcKey()
            val _ = EcdsaPublicKey(decoded.publicPoint, preferCompressedRepresentation = true).asn1.toDer()
            decoded.sourceFormat shouldBe "SubjectPublicKeyInfo"
        }
        "decodes from its fresh encoding into a key with a source" {
            PublicKey.fromAsn1(compressedDer()).sourceFormat shouldBe "SubjectPublicKeyInfo"
        }
    }

    "A public key decoded from compressed and from uncompressed encodings" - {
        "is the same key" {
            val compressedDer = compressedDer()
            // --8<-- [start:core-semantic-equality]
            val uncompressed = PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem)
        /* (1)! */ val compressed = PublicKey.fromAsn1(compressedDer)
        /* (2)! */ val sameMeaning = uncompressed == compressed
            // --8<-- [end:core-semantic-equality]
            sameMeaning shouldBe true
        }
        "has the same hash code" {
            PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem).hashCode() shouldBe
                PublicKey.fromAsn1(compressedDer()).hashCode()
        }
        "keeps its distinct encodings" {
            PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem).asn1.toDer() shouldNotBe
                PublicKey.fromAsn1(compressedDer()).asn1.toDer()
        }
    }

    "A public key decoded through the provider" - {
        "equals the explicitly decoded key, also from its wire model and TLV" {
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
        }
        "encodes as a TLV whose DER is the decoded DER" {
            val der = PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem).asn1.toDer()
            PublicKey.fromAsn1(der).asn1.toTlv().derEncoded shouldBe der
        }
    }
}
