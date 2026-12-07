package at.asitplus.signum.examples.core

import at.asitplus.awesn1.crypto.X509SignatureValue
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.asn1
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

/** The example ECDSA signature, decoded from DER. */
private fun signatureFromDer() = EcdsaSignature.fromRawSignatureValue(hexToBytes(CoreExampleFixtures.signatureDerHex))

/** The example ECDSA signature as raw r||s on P-384. */
private fun rawRS(): ByteArray = signatureFromDer().withCurve(ECCurve.SECP_384_R_1).p1363Bytes

val SignatureFormatInteropExample by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {

    "One ECDSA signature as raw r||s and as DER" - {
        "converts from DER to raw r||s and back, and verifies" {
            val derFromX509OrJca = hexToBytes(CoreExampleFixtures.signatureDerHex)
            val message = CoreExampleFixtures.signedMessage
            val publicKey = PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem)
            Signum.installSupreme()
            // --8<-- [start:core-e10-signature-interop]
            // DER (X.509, JCA): SEQUENCE { r INTEGER, s INTEGER }
        /* (1)! */ val fromDer = EcdsaSignature.fromRawSignatureValue(derFromX509OrJca)

            // raw r‖s (JOSE, COSE): fixed width, two scalars side by side
        /* (2)! */ val rawRS: ByteArray = fromDer.withCurve(ECCurve.SECP_384_R_1).p1363Bytes

            // and back: raw r‖s → semantic signature → DER
        /* (3)! */ val fromRaw = EcdsaSignature.fromP1363Bytes(rawRS)
        /* (4)! */ val backToDer: ByteArray = fromRaw.asn1.toRepresentation().rawBytes
        /* (5)! */ backToDer shouldBe derFromX509OrJca

            // either way, it is the same signature, and it verifies
        /* (6)! */ fromRaw shouldBe fromDer
        /* (7)! */ val verifier = EcdsaAlgorithm.withSHA384.verifierFor(publicKey)
        /* (8)! */ val verified = verifier.verify(message, fromRaw)
            // --8<-- [end:core-e10-signature-interop]
            backToDer.toList() shouldBe derFromX509OrJca.toList()
            fromRaw shouldBe fromDer
            verified shouldBe SignatureVerifier.Success
        }
        "is 96 bytes as raw r||s on P-384" {
            rawRS().size shouldBe 96
        }
        "starts with r, left-padded to 48 bytes, as raw r||s" {
            rawRS().copyOfRange(0, 48).toList() shouldBe signatureFromDer().r.toByteArray().let { r ->
                ByteArray(48 - r.size) + r
            }.toList()
        }
        "verifies in its DER form" {
            Signum.installSupreme()
            val publicKey = PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem)
            EcdsaAlgorithm.withSHA384.verifierFor(publicKey)
                .verify(CoreExampleFixtures.signedMessage, signatureFromDer()) shouldBe SignatureVerifier.Success
        }
    }
}
