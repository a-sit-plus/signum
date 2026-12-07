package at.asitplus.signum.examples.josefmldsa

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.JwsHeader
import at.asitplus.signum.indispensable.josef.JwkType
import at.asitplus.signum.indispensable.josef.JwsSigner
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.josef.jsonWebKey
import at.asitplus.signum.indispensable.josef.jwkId
import at.asitplus.signum.indispensable.josef.mldsa.ML_DSA_65
import at.asitplus.signum.indispensable.josef.mldsa.installJosefMlDsa
import at.asitplus.signum.indispensable.josef.toJwsAlgorithm
import at.asitplus.signum.indispensable.pki.CertificateChain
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
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.Transient

/** A minimal JWS header: only `alg`. */
@Serializable
private data class AlgHeader(@SerialName("alg") override val algorithm: JwsAlgorithm) : JwsHeader {
    @Transient override val keyId: String? = null
    @Transient override val type: String? = null
    @Transient override val contentType: String? = null
    @Transient override val certificateChain: CertificateChain? = null
    @Transient override val jsonWebKey: JsonWebKey? = null
    @Transient override val jsonWebKeySetUrl: String? = null
    @Transient override val certificateUrl: String? = null
    @Transient override val certificateSha1Thumbprint: ByteArray? = null
    @Transient override val certificateSha256Thumbprint: ByteArray? = null
    @Transient override val crit: List<String>? = null
}

val MlDsaJwsExample by testSuite {
    // --8<-- [start:josef-mldsa-install]
    /* (1)! */ Signum.installSupremeMlDsa()
    /* (2)! */ Signum.installJosefMlDsa()
    // --8<-- [end:josef-mldsa-install]

    test("josef-mldsa-sign: an ML-DSA-65 JWS signs, decodes and verifies") {
        // --8<-- [start:josef-mldsa-sign]
        val signer = Signer.Ephemeral { mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_65 } }
        /* (1)! */ val algorithm = signer.signatureAlgorithm.toJwsAlgorithm()
        /* (2)! */ val jws = JwsSigner(listOf(signer)).signCompact(AlgHeader(algorithm), "post-quantum")

        /* (3)! */ val received = JwsCompact<AlgHeader, String>(jws.toString())
        /* (4)! */ received.header.algorithm shouldBe JwsAlgorithm.Signature.ML_DSA_65
        /* (5)! */ JwsAlgorithm.Signature.ML_DSA_65.verifierFor(signer.publicKey)
            .verify(received.signatureInput, received.signature)
        // --8<-- [end:josef-mldsa-sign]
        algorithm shouldBeSameInstanceAs JwsAlgorithm.Signature.ML_DSA_65
        received.raw.plainProtectedHeader.decodeToString() shouldBe """{"alg":"ML-DSA-65"}"""
        received.signature.shouldBeInstanceOf<MlDsaSignature>()
        JwsAlgorithm.Signature.ML_DSA_65.verifierFor(signer.publicKey)
            .verify(received.signatureInput, received.signature) shouldBe SignatureVerifier.Success
        shouldThrow<InvalidSignature> {
            JwsAlgorithm.Signature.ML_DSA_65.verifierFor(signer.publicKey)
                .verify(received.signatureInput + '.'.code.toByte(), received.signature)
        }
    }

    test("josef-mldsa-akp: an ML-DSA public key travels as an AKP JWK") {
        val signer = Signer.Ephemeral { mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_65 } }

        // --8<-- [start:josef-mldsa-akp]
        /* (1)! */ val jwk: JsonWebKey = signer.publicKey.jsonWebKey
        /* (2)! */ val published: JsonWebKey = jwk.copy(keyId = jwk.jwkThumbprint.substringAfterLast(':'))
        /* (3)! */ val received: PublicKey = published.toPublicKey()
        // --8<-- [end:josef-mldsa-akp]
        jwk.type shouldBeSameInstanceAs JwkType.AKP
        jwk.algorithm shouldBeSameInstanceAs JwsAlgorithm.Signature.ML_DSA_65
        received shouldBe signer.publicKey
        received.jwkId shouldBe published.keyId
        val json = joseCompliantSerializer.encodeToString(JsonWebKey.serializer(), jwk)
        json.startsWith("""{"alg":"ML-DSA-65","kty":"AKP","pub":""") shouldBe true
        joseCompliantSerializer.decodeFromString(JsonWebKey.serializer(), json).toPublicKey() shouldBe signer.publicKey
    }
}
