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
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.CborLabel

/** A minimal COSE header: only `alg`. */
@Serializable
private data class AlgHeader(@CborLabel(1) override val algorithm: CoseAlgorithm? = null) : CoseHeader

val MlDsaCoseExample by testSuite {
    // --8<-- [start:cosef-mldsa-install]
    /* (1)! */ Signum.installSupremeMlDsa()
    /* (2)! */ Signum.installCosefMlDsa()
    // --8<-- [end:cosef-mldsa-install]

    test("cosef-mldsa-sign: an ML-DSA-87 COSE_Sign1 signs, decodes and verifies") {
        val payload = "post-quantum".encodeToByteArray()
        // --8<-- [start:cosef-mldsa-sign]
        val signer = Signer.Ephemeral { mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_87 } }
        /* (1)! */ val header = AlgHeader(signer.signatureAlgorithm.toCoseAlgorithm())
        val bytes = CoseSigner(signer).sign1(header, payload).encodeToByteArray()

        /* (2)! */ val received = CoseSign1<AlgHeader, ByteArray>(bytes)
        /* (3)! */ received.header.algorithm shouldBe CoseAlgorithm.Signature.ML_DSA_87
        CoseAlgorithm.Signature.ML_DSA_87.verifierFor(signer.publicKey)
            .verify(received.signatureInput(), received.signature)
        // --8<-- [end:cosef-mldsa-sign]
        header.algorithm shouldBeSameInstanceAs CoseAlgorithm.Signature.ML_DSA_87
        CoseAlgorithm.Signature.ML_DSA_87.coseValue shouldBe -50
        received.payload shouldBe payload
        received.signature.shouldBeInstanceOf<MlDsaSignature>()
        CoseAlgorithm.Signature.ML_DSA_87.verifierFor(signer.publicKey)
            .verify(received.signatureInput(), received.signature) shouldBe SignatureVerifier.Success
        shouldThrow<InvalidSignature> {
            CoseAlgorithm.Signature.ML_DSA_87.verifierFor(signer.publicKey)
                .verify(received.signatureInput() + 0.toByte(), received.signature)
        }
    }

    test("cosef-mldsa-akp: an ML-DSA public key travels as an AKP COSE_Key") {
        val signer = Signer.Ephemeral { mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_87 } }

        // --8<-- [start:cosef-mldsa-akp]
        /* (1)! */ val coseKey: CoseKey = signer.publicKey.coseKey
        /* (2)! */ val published: CoseKey = coseKey.copy(keyId = coseKey.coseKeyThumbprint())
        /* (3)! */ val received: PublicKey = published.toPublicKey()
        // --8<-- [end:cosef-mldsa-akp]
        coseKey.type shouldBeSameInstanceAs CoseKeyType.AKP
        coseKey.algorithm shouldBeSameInstanceAs CoseAlgorithm.Signature.ML_DSA_87
        received shouldBe signer.publicKey
        received.coseKid shouldBe published.keyId
        val bytes = coseCompliantSerializer.encodeToByteArray(CoseKey.serializer(), published)
        coseCompliantSerializer.decodeFromByteArray(CoseKey.serializer(), bytes).toPublicKey() shouldBe signer.publicKey
    }
}
