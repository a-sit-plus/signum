package at.asitplus.signum.examples.core

import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.KnownOIDs
import at.asitplus.awesn1.ecdsaWithSHA384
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
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

/** The example ECDSA signature, decoded from DER without a curve. */
private fun ecdsaSignature() = EcdsaSignature.fromRawSignatureValue(hexToBytes(CoreExampleFixtures.signatureDerHex))

/** The example RSA signature: 256 bytes counting up. */
private fun rsaSignature() = RsaSignature(ByteArray(256) { it.toByte() })

val SignatureExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {

    "ECDSA and RSA signatures are both Signatures" {
        val derSignature = hexToBytes(CoreExampleFixtures.signatureDerHex)
        // --8<-- [start:core-signature-types]
    /* (1)! */ val ecdsa = EcdsaSignature.fromRawSignatureValue(derSignature)
    /* (2)! */ val definite = ecdsa.withCurve(ECCurve.SECP_384_R_1)
    /* (3)! */ val rsa = RsaSignature(ByteArray(256) { it.toByte() })
        val signatures: List<Signature> = listOf(definite, rsa)
        // --8<-- [end:core-signature-types]
        signatures.size shouldBe 2
    }

    "An ECDSA signature given its curve" - {
        "keeps r" { ecdsaSignature().withCurve(ECCurve.SECP_384_R_1).r shouldBe ecdsaSignature().r }
        "keeps s" { ecdsaSignature().withCurve(ECCurve.SECP_384_R_1).s shouldBe ecdsaSignature().s }
        "encodes as 96 bytes of r||s on P-384" {
            ecdsaSignature().withCurve(ECCurve.SECP_384_R_1).p1363Bytes.size shouldBe 96
        }
        "equals the signature without a curve" {
            ecdsaSignature() shouldBe ecdsaSignature().withCurve(ECCurve.SECP_384_R_1)
        }
    }

    "An RSA signature" - {
        "keeps its 256 bytes" { rsaSignature().rawBytes.size shouldBe 256 }
        "equals a signature over the same bytes" { rsaSignature() shouldBe RsaSignature(ByteArray(256) { it.toByte() }) }
    }

    "ECDSA with SHA-384" - {
        "encodes as the ecdsa-with-SHA384 AlgorithmIdentifier and decodes from its DER" {
            // --8<-- [start:core-algid-x509]
            val algorithm = EcdsaAlgorithm.withSHA384
        /* (1)! */ val algorithmIdentifier: X509AlgorithmIdentifier = algorithm.asn1.toRepresentation()
            val der = algorithm.asn1.toDer()
        /* (2)! */ val parsed = SignatureAlgorithm.fromAsn1(der)
            // --8<-- [end:core-algid-x509]
            algorithmIdentifier.oid shouldBe KnownOIDs.ecdsaWithSHA384
            parsed shouldBe algorithm
        }
        "re-encodes to the same DER after decoding" {
            val der = EcdsaAlgorithm.withSHA384.asn1.toDer()
            SignatureAlgorithm.fromAsn1(der).asn1.toDer() shouldBe der
        }
    }
}
