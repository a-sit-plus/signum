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
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldStartWith
import io.kotest.matchers.types.shouldBeInstanceOf

private val document = "Sign me, quantumly!".encodeToByteArray()

private suspend fun signer(set: MlDsaParameterSet) = Signer.Ephemeral { mlDsa { parameterSet = set } }

/** An ML-DSA-65 signer and its private key, exported as PKCS#8 PEM and decoded again. */
private suspend fun exportedAndDecoded(): Pair<Signer.WithExportableKey, MlDsaPrivateKey.WithoutPublicKey> {
    val signer = signer(MlDsaParameterSet.ML_DSA_65) as Signer.WithExportableKey
    val pkcs8Pem = signer.exportPrivateKey().asn1.toPem()
    return signer to PrivateKey.fromAsn1(pkcs8Pem) as MlDsaPrivateKey.WithoutPublicKey
}

/** The ML-DSA page: software keys, signing, key encodings and PKCS#8 import, on every Supreme target. */
val MlDsaExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    // --8<-- [start:mldsa-install]
    Signum.installSupremeMlDsa()
    // --8<-- [end:mldsa-install]

    "An ML-DSA-87 signature" - {
        "verifies" {
            // --8<-- [start:mldsa-sign]
        /* (1)! */ val signer = Signer.Ephemeral {
                    mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_87 }
                }
                val signature = signer.sign(document).signature

        /* (2)! */ val verifier = MlDsaSignatureAlgorithm.ML_DSA_87
                    .verifierFor(signer.publicKey)
        /* (3)! */ val result = verifier.verify(document, signature)
            // --8<-- [end:mldsa-sign]
            result shouldBe SignatureVerifier.Success
        }
        "is an MlDsaSignature" {
            signer(MlDsaParameterSet.ML_DSA_87).sign(document).signature.shouldBeInstanceOf<MlDsaSignature>()
        }
        "fails verification over another document" {
            val signer = signer(MlDsaParameterSet.ML_DSA_87)
            val signature = signer.sign(document).signature
            shouldThrow<InvalidSignature> {
                MlDsaSignatureAlgorithm.ML_DSA_87.verifierFor(signer.publicKey).verify(document + 0, signature)
            }
        }
    }

    "An ML-DSA-65 public key" - {
        "round-trips through PEM and did:key" {
            val publicKey = signer(MlDsaParameterSet.ML_DSA_65).publicKey

            // --8<-- [start:mldsa-public-key]
        /* (1)! */ val pem = publicKey.asn1.toPem()
                val fromPem = PublicKey.fromAsn1(pem) as MlDsaPublicKey

        /* (2)! */ val did = publicKey.didEncoded
                val fromDid = PublicKey.fromDid(did)
            // --8<-- [end:mldsa-public-key]
            fromPem shouldBe publicKey
            fromDid shouldBe publicKey
        }
        "encodes as a PEM public key" {
            signer(MlDsaParameterSet.ML_DSA_65).publicKey.asn1.toPem() shouldStartWith "-----BEGIN PUBLIC KEY-----"
        }
        "decodes from PEM with its parameter set" {
            val pem = signer(MlDsaParameterSet.ML_DSA_65).publicKey.asn1.toPem()
            (PublicKey.fromAsn1(pem) as MlDsaPublicKey).parameterSet shouldBe MlDsaParameterSet.ML_DSA_65
        }
        "encodes as a did:key" { signer(MlDsaParameterSet.ML_DSA_65).publicKey.didEncoded shouldStartWith "did:key:" }
    }

    "An exported ML-DSA-65 private key" - {
        "imports into a signer with the same public key" {
            val signer = signer(MlDsaParameterSet.ML_DSA_65) as Signer.WithExportableKey
            val pkcs8Pem = signer.exportPrivateKey().asn1.toPem()

            // --8<-- [start:mldsa-private-key]
        /* (1)! */ val privateKey =
                    PrivateKey.fromAsn1(pkcs8Pem) as MlDsaPrivateKey.WithoutPublicKey
        /* (2)! */ val withPublicKey = privateKey.withPublicKey()
        /* (3)! */ val imported = MlDsaSignatureAlgorithm.ML_DSA_65.signerFor(withPublicKey)
            // --8<-- [end:mldsa-private-key]
            imported.publicKey shouldBe signer.publicKey
        }
        "keeps the seed of the original key" {
            val (signer, decoded) = exportedAndDecoded()
            decoded.seed shouldBe (signer.exportPrivateKey() as MlDsaPrivateKey).seed
        }
        "imports into a signer whose signatures verify with the original public key" {
            val (signer, decoded) = exportedAndDecoded()
            val imported = MlDsaSignatureAlgorithm.ML_DSA_65.signerFor(decoded.withPublicKey())
            MlDsaSignatureAlgorithm.ML_DSA_65.verifierFor(signer.publicKey)
                .verify(document, imported.sign(document).signature) shouldBe SignatureVerifier.Success
        }
    }
}
