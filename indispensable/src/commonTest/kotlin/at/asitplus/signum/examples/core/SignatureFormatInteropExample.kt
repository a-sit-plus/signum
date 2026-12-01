package at.asitplus.signum.examples.core

import at.asitplus.awesn1.crypto.X509SignatureValue
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.asn1
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupreme
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe

val SignatureFormatInteropExample by testSuite {

    test("one ECDSA signature as raw r||s and as DER") {
        val derFromX509OrJca = hexToBytes(CoreExampleFixtures.signatureDerHex)
        val message = CoreExampleFixtures.signedMessage
        val publicKey = PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem)
        Signum.installSupreme()
        // --8<-- [start:core-e10-signature-interop]
        // DER (X.509, JCA): SEQUENCE { r INTEGER, s INTEGER }
        /* (1)! */ val fromDer = EcdsaSignature.fromRawSignatureValue(derFromX509OrJca)

        // raw r‖s (JOSE, COSE): fixed width, two scalars side by side
        /* (2)! */ val rawRS: ByteArray = fromDer.withCurve(ECCurve.SECP_256_R_1).p1363Bytes

        // and back: raw r‖s → semantic signature → DER
        /* (3)! */ val fromRaw = EcdsaSignature.fromP1363Bytes(rawRS)
        /* (4)! */ val backToDer: ByteArray = fromRaw.asn1.toRepresentation().rawBytes
        /* (5)! */ backToDer shouldBe derFromX509OrJca

        // either way, it is the same signature, and it verifies
        /* (6)! */ fromRaw shouldBe fromDer
        /* (7)! */ val verifier = SignatureAlgorithm.ECDSAwithSHA256.verifierFor(publicKey)
        /* (8)! */ val verified = verifier.verify(message, fromRaw)
        // --8<-- [end:core-e10-signature-interop]
        rawRS.size shouldBe 64
        rawRS.copyOfRange(0, 32).toList() shouldBe fromDer.r.toByteArray().let { r ->
            ByteArray(32 - r.size) + r
        }.toList()
        backToDer.toList() shouldBe derFromX509OrJca.toList()
        fromRaw shouldBe fromDer
        verified shouldBe SignatureVerifier.Success
        verifier.verify(message, fromDer) shouldBe SignatureVerifier.Success
    }
}
