@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.examples.cosefmldsa

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.cosef.CoseKey
import at.asitplus.signum.indispensable.cosef.CoseKeyType
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.CoseSigner
import at.asitplus.signum.indispensable.cosef.coseKey
import at.asitplus.signum.indispensable.cosef.coseKid
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.cosef.mldsa.ML_DSA_87
import at.asitplus.signum.indispensable.cosef.mldsa.installCosefMlDsa
import at.asitplus.signum.indispensable.cosef.toCoseAlgorithm
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupremeMlDsa
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.CborLabel

/** A minimal COSE header: only `alg`. */
@Serializable
private data class AlgHeader(@CborLabel(1) override val algorithm: CoseAlgorithm? = null) : CoseHeader

private val payload = "post-quantum".encodeToByteArray()

private suspend fun mlDsa87Signer() = Signer.Ephemeral { mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_87 } }

/** A signer and the `COSE_Sign1` it signed over [payload], decoded again. */
private suspend fun signedAndDecoded(): Pair<Signer, CoseSign1<AlgHeader, ByteArray>> {
    val signer = mlDsa87Signer()
    val bytes = CoseSigner(signer).sign1(AlgHeader(signer.signatureAlgorithm.toCoseAlgorithm()), payload).encodeToByteArray()
    return signer to CoseSign1<AlgHeader, ByteArray>(bytes)
}

/** A signer's public key as a COSE_Key with its thumbprint as `kid`. */
private suspend fun publishedCoseKey(): Pair<Signer, CoseKey> {
    val signer = mlDsa87Signer()
    val coseKey = signer.publicKey.coseKey
    return signer to coseKey.copy(keyId = coseKey.coseKeyThumbprint())
}

val MlDsaCoseExample by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    // --8<-- [start:cosef-mldsa-install]
/* (1)! */ Signum.installSupremeMlDsa()
/* (2)! */ Signum.installCosefMlDsa()
    // --8<-- [end:cosef-mldsa-install]

    "ML-DSA-87 COSE algorithm" - {
        "is what an ML-DSA-87 signer maps to" {
            mlDsa87Signer().signatureAlgorithm.toCoseAlgorithm() shouldBeSameInstanceAs CoseAlgorithm.Signature.ML_DSA_87
        }
        "has the value -50" { CoseAlgorithm.Signature.ML_DSA_87.coseValue shouldBe -50 }
    }

    "An ML-DSA-87 COSE_Sign1" - {
        "verifies after decoding" {
            // --8<-- [start:cosef-mldsa-sign]
            val signer = Signer.Ephemeral { mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_87 } }
        /* (1)! */ val header = AlgHeader(signer.signatureAlgorithm.toCoseAlgorithm())
            val bytes = CoseSigner(signer).sign1(header, payload).encodeToByteArray()

        /* (2)! */ val received = CoseSign1<AlgHeader, ByteArray>(bytes)
        /* (3)! */ received.header.algorithm shouldBe CoseAlgorithm.Signature.ML_DSA_87
            CoseAlgorithm.Signature.ML_DSA_87.verifierFor(signer.publicKey)
                .verify(received.signatureInput(), received.signature)
            // --8<-- [end:cosef-mldsa-sign]
        }
        "decodes to the signed payload" { signedAndDecoded().second.payload shouldBe payload }
        "decodes to an ML-DSA signature" { signedAndDecoded().second.signature.shouldBeInstanceOf<MlDsaSignature>() }
        "fails verification with a changed signature input" {
            val (signer, received) = signedAndDecoded()
            shouldThrow<InvalidSignature> {
                CoseAlgorithm.Signature.ML_DSA_87.verifierFor(signer.publicKey)
                    .verify(received.signatureInput() + 0.toByte(), received.signature)
            }
        }
    }

    "An ML-DSA public key as AKP COSE_Key" - {
        "converts back to the same public key" {
            val signer = mlDsa87Signer()

            // --8<-- [start:cosef-mldsa-akp]
        /* (1)! */ val coseKey: CoseKey = signer.publicKey.coseKey
        /* (2)! */ val published: CoseKey = coseKey.copy(keyId = coseKey.coseKeyThumbprint())
        /* (3)! */ val received: PublicKey = published.toPublicKey()
            // --8<-- [end:cosef-mldsa-akp]
            received shouldBe signer.publicKey
        }
        "has key type AKP" { mlDsa87Signer().publicKey.coseKey.type shouldBeSameInstanceAs CoseKeyType.AKP }
        "names ML-DSA-87 as its algorithm" {
            mlDsa87Signer().publicKey.coseKey.algorithm shouldBeSameInstanceAs CoseAlgorithm.Signature.ML_DSA_87
        }
        "keeps its kid as the converted key's coseKid" {
            val published = publishedCoseKey().second
            published.toPublicKey().coseKid shouldBe published.keyId
        }
        "converts to the same public key after a CBOR round trip" {
            val (signer, published) = publishedCoseKey()
            val bytes = coseCompliantSerializer.encodeToByteArray(CoseKey.serializer(), published)
            coseCompliantSerializer.decodeFromByteArray(CoseKey.serializer(), bytes).toPublicKey() shouldBe signer.publicKey
        }
    }
}
