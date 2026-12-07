package at.asitplus.signum.examples.core

import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.KnownOIDs
import at.asitplus.awesn1.ecdsaWithSHA256
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.RsaSignature
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.asn1
import at.asitplus.signum.indispensable.sign.fromAsn1
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf

val SignatureExamples by testSuite {

    test("core-signature-types") {
        val derSignature = hexToBytes(CoreExampleFixtures.signatureDerHex)
        // --8<-- [start:core-signature-types]
        /* (1)! */ val ecdsa = EcdsaSignature.fromRawSignatureValue(derSignature)
        /* (2)! */ val definite = ecdsa.withCurve(ECCurve.SECP_256_R_1)
        /* (3)! */ val rsa = RsaSignature(ByteArray(256) { it.toByte() })
        val signatures: List<Signature> = listOf(definite, rsa)
        // --8<-- [end:core-signature-types]
        signatures.size shouldBe 2
        definite.r shouldBe ecdsa.r
        definite.s shouldBe ecdsa.s
        definite.p1363Bytes.size shouldBe 64
        ecdsa shouldBe definite
        rsa.rawBytes.size shouldBe 256
        rsa shouldBe RsaSignature(ByteArray(256) { it.toByte() })
    }

    test("core-algid-x509") {
        // --8<-- [start:core-algid-x509]
        val algorithm = EcdsaAlgorithm.withSHA256
        /* (1)! */ val algorithmIdentifier: X509AlgorithmIdentifier = algorithm.asn1.toRepresentation()
        val der = algorithm.asn1.toDer()
        /* (2)! */ val parsed = SignatureAlgorithm.fromAsn1(der)
        // --8<-- [end:core-algid-x509]
        algorithmIdentifier.oid shouldBe KnownOIDs.ecdsaWithSHA256
        parsed shouldBe algorithm
        parsed.asn1.toDer() shouldBe der
    }
}
