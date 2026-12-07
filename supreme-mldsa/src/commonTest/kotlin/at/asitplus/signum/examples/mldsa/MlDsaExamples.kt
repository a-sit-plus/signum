@file:OptIn(SecretExposure::class)

package at.asitplus.signum.examples.mldsa

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPrivateKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.signerFor
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupremeMlDsa
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldStartWith
import io.kotest.matchers.types.shouldBeInstanceOf

/** The ML-DSA page: software keys, signing, key encodings and PKCS#8 import, on every Supreme target. */
val MlDsaExamples by testSuite {
    // --8<-- [start:mldsa-install]
    Signum.installSupremeMlDsa()
    // --8<-- [end:mldsa-install]

    val document = "Sign me, quantumly!".encodeToByteArray()

    test("mldsa-sign: an ML-DSA-87 signature verifies") {
        // --8<-- [start:mldsa-sign]
        /* (1)! */ val signer = Signer.Ephemeral {
                mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_87 }
            }
            val signature = signer.sign(document).signature

        /* (2)! */ val verifier = MlDsaSignatureAlgorithm.ML_DSA_87
                .verifierFor(signer.publicKey)
        /* (3)! */ val result = verifier.verify(document, signature)
        // --8<-- [end:mldsa-sign]
        signature.shouldBeInstanceOf<MlDsaSignature>()
        result shouldBe SignatureVerifier.Success
        shouldThrow<InvalidSignature> { verifier.verify(document + 0, signature) }
    }

    test("mldsa-public-key: an ML-DSA public key round-trips through PEM and did:key") {
        val publicKey = Signer.Ephemeral { mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_65 } }.publicKey

        // --8<-- [start:mldsa-public-key]
        /* (1)! */ val pem = publicKey.asn1.toPem()
            val fromPem = PublicKey.fromAsn1(pem) as MlDsaPublicKey

        /* (2)! */ val did = publicKey.didEncoded
            val fromDid = PublicKey.fromDid(did)
        // --8<-- [end:mldsa-public-key]
        pem shouldStartWith "-----BEGIN PUBLIC KEY-----"
        fromPem shouldBe publicKey
        fromPem.parameterSet shouldBe MlDsaParameterSet.ML_DSA_65
        did shouldStartWith "did:key:"
        fromDid shouldBe publicKey
    }

    test("mldsa-private-key: an exported ML-DSA private key imports into a signer with the same public key") {
        val signer = Signer.Ephemeral { mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_65 } }
        val pkcs8Pem = (signer as Signer.WithExportableKey).exportPrivateKey().asn1.toPem()

        // --8<-- [start:mldsa-private-key]
        /* (1)! */ val privateKey =
                PrivateKey.fromAsn1(pkcs8Pem) as MlDsaPrivateKey.WithoutPublicKey
        /* (2)! */ val withPublicKey = privateKey.withPublicKey()
        /* (3)! */ val imported = MlDsaSignatureAlgorithm.ML_DSA_65.signerFor(withPublicKey)
        // --8<-- [end:mldsa-private-key]
        imported.publicKey shouldBe signer.publicKey
        privateKey.seed shouldBe (signer.exportPrivateKey() as MlDsaPrivateKey).seed
        MlDsaSignatureAlgorithm.ML_DSA_65.verifierFor(signer.publicKey)
            .verify(document, imported.sign(document).signature) shouldBe SignatureVerifier.Success
    }
}
