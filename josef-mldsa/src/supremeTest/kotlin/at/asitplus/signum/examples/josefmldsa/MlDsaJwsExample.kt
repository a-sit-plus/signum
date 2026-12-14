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
import at.asitplus.signum.indispensable.pki.CertificateChainBytes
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
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.Transient

/** A minimal JWS header: only `alg`. */
@Serializable
private data class AlgHeader(@SerialName("alg") override val algorithm: JwsAlgorithm) : JwsHeader {
    @Transient override val keyId: String? = null
    @Transient override val type: String? = null
    @Transient override val contentType: String? = null
    @Transient override val certificateChain: CertificateChainBytes? = null
    @Transient override val jsonWebKey: JsonWebKey? = null
    @Transient override val jsonWebKeySetUrl: String? = null
    @Transient override val certificateUrl: String? = null
    @Transient override val certificateSha1Thumbprint: ByteArray? = null
    @Transient override val certificateSha256Thumbprint: ByteArray? = null
    @Transient override val crit: List<String>? = null
}

private suspend fun mlDsa65Signer() = Signer.Ephemeral { mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_65 } }

/** A signer and the compact JWS it signed over `"post-quantum"`, decoded again. */
private suspend fun signedAndDecoded(): Pair<Signer, JwsCompact<AlgHeader, String>> {
    val signer = mlDsa65Signer()
    val jws = JwsSigner(listOf(signer)).signCompact(AlgHeader(signer.signatureAlgorithm.toJwsAlgorithm()), "post-quantum")
    return signer to JwsCompact<AlgHeader, String>(jws.toString())
}

/** A signer's public key as a JWK with its thumbprint as `kid`. */
private suspend fun publishedJwk(): Pair<Signer, JsonWebKey> {
    val signer = mlDsa65Signer()
    val jwk = signer.publicKey.jsonWebKey
    return signer to jwk.copy(keyId = jwk.jwkThumbprint.substringAfterLast(':'))
}

val MlDsaJwsExample by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    // --8<-- [start:josef-mldsa-install]
/* (1)! */ Signum.installSupremeMlDsa()
/* (2)! */ Signum.installJosefMlDsa()
    // --8<-- [end:josef-mldsa-install]

    "An ML-DSA-65 signer" - {
        "maps to the JWS algorithm ML-DSA-65" {
            mlDsa65Signer().signatureAlgorithm.toJwsAlgorithm() shouldBeSameInstanceAs JwsAlgorithm.Signature.ML_DSA_65
        }
    }

    "An ML-DSA-65 compact JWS" - {
        "verifies after decoding" {
            // --8<-- [start:josef-mldsa-sign]
            val signer = Signer.Ephemeral { mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_65 } }
        /* (1)! */ val algorithm = signer.signatureAlgorithm.toJwsAlgorithm()
        /* (2)! */ val jws = JwsSigner(listOf(signer)).signCompact(AlgHeader(algorithm), "post-quantum")

        /* (3)! */ val received = JwsCompact<AlgHeader, String>(jws.toString())
        /* (4)! */ received.header.algorithm shouldBe JwsAlgorithm.Signature.ML_DSA_65
        /* (5)! */ JwsAlgorithm.Signature.ML_DSA_65.verifierFor(signer.publicKey)
                .verify(received.signatureInput, received.signature)
            // --8<-- [end:josef-mldsa-sign]
        }
        "has the protected header {\"alg\":\"ML-DSA-65\"}" {
            signedAndDecoded().second.raw.plainProtectedHeader.decodeToString() shouldBe """{"alg":"ML-DSA-65"}"""
        }
        "decodes to an ML-DSA signature" { signedAndDecoded().second.signature.shouldBeInstanceOf<MlDsaSignature>() }
        "fails verification with a changed signature input" {
            val (signer, received) = signedAndDecoded()
            shouldThrow<InvalidSignature> {
                JwsAlgorithm.Signature.ML_DSA_65.verifierFor(signer.publicKey)
                    .verify(received.signatureInput + '.'.code.toByte(), received.signature)
            }
        }
    }

    "An ML-DSA public key as AKP JWK" - {
        "converts back to the same public key" {
            val signer = mlDsa65Signer()

            // --8<-- [start:josef-mldsa-akp]
        /* (1)! */ val jwk: JsonWebKey = signer.publicKey.jsonWebKey
        /* (2)! */ val published: JsonWebKey = jwk.copy(keyId = jwk.jwkThumbprint.substringAfterLast(':'))
        /* (3)! */ val received: PublicKey = published.toPublicKey()
            // --8<-- [end:josef-mldsa-akp]
            received shouldBe signer.publicKey
        }
        "has key type AKP" { mlDsa65Signer().publicKey.jsonWebKey.type shouldBeSameInstanceAs JwkType.AKP }
        "names ML-DSA-65 as its algorithm" {
            mlDsa65Signer().publicKey.jsonWebKey.algorithm shouldBeSameInstanceAs JwsAlgorithm.Signature.ML_DSA_65
        }
        "keeps its kid as the converted key's jwkId" {
            val published = publishedJwk().second
            published.toPublicKey().jwkId shouldBe published.keyId
        }
        "serializes with alg, kty and pub, in that order" {
            joseCompliantSerializer.encodeToString(JsonWebKey.serializer(), mlDsa65Signer().publicKey.jsonWebKey)
                .startsWith("""{"alg":"ML-DSA-65","kty":"AKP","pub":""") shouldBe true
        }
        "converts to the same public key after a JSON round trip" {
            val signer = mlDsa65Signer()
            val json = joseCompliantSerializer.encodeToString(JsonWebKey.serializer(), signer.publicKey.jsonWebKey)
            joseCompliantSerializer.decodeFromString(JsonWebKey.serializer(), json).toPublicKey() shouldBe signer.publicKey
        }
    }
}
