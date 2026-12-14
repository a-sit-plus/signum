package at.asitplus.signum.examples.josefmldsa

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JsonWebKeySet
import at.asitplus.signum.indispensable.josef.JwkType
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsGeneral
import at.asitplus.signum.indispensable.josef.JwsHeader
import at.asitplus.signum.indispensable.josef.JwsHeaderWrapped
import at.asitplus.signum.indispensable.josef.JwsSigner
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.josef.jsonWebKey
import at.asitplus.signum.indispensable.josef.mldsa.ML_DSA_65
import at.asitplus.signum.indispensable.josef.mldsa.installJosefMlDsa
import at.asitplus.signum.indispensable.josef.toFlattened
import at.asitplus.signum.indispensable.josef.toGeneral
import at.asitplus.signum.indispensable.josef.toJwsAlgorithm
import at.asitplus.signum.indispensable.josef.typed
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
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.ints.shouldBeGreaterThan
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.Transient

// --8<-- [start:josef-mldsa-dual-manifest]
/** A firmware release as the vendor announces it: the version and the SHA-256 digest of the image. */
@Serializable
data class ReleaseManifest(
    @SerialName("version") val version: String,
    @SerialName("sha256") val sha256: String,
)
// --8<-- [end:josef-mldsa-dual-manifest]

/** A JWS header with `alg` and `kid`, nothing else. */
@Serializable
data class KidHeader(
    @SerialName("alg") override val algorithm: JwsAlgorithm,
    @SerialName("kid") override val keyId: String,
) : JwsHeader {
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

/** The RFC 7638 thumbprint, as in the JWKS rotation example of `indispensable-josef`. */
private fun PublicKey.thumbprintKid(): String = jsonWebKey.jwkThumbprint.substringAfterLast(':')

/** Selects a key by `kid`, as in the JWKS rotation example of `indispensable-josef`. */
private fun JsonWebKeySet.select(keyId: String?): JsonWebKey =
    requireNotNull(keys.firstOrNull { it.keyId == keyId }) { "Unknown kid: $keyId" }

// --8<-- [start:josef-mldsa-dual-verify]
suspend fun verifyRelease(json: String, jwks: JsonWebKeySet): ReleaseManifest {
/* (1)! */ val required = setOf(JwsAlgorithm.Signature.ES384, JwsAlgorithm.Signature.ML_DSA_65)
    val jws = joseCompliantSerializer.decodeFromString<JwsGeneral.Raw>(json).typed<KidHeader, ReleaseManifest>()
    val verified = jws.headers.mapIndexed { index, header ->
    /* (2)! */ val algorithm = requireNotNull(required.firstOrNull { it == header.algorithm }) {
            "Unexpected algorithm: ${header.algorithm}"
        }
    /* (3)! */ val key = jwks.select(header.keyId).toPublicKey()
    /* (4)! */ algorithm.verifierFor(key).verify(jws.signatureInputs[index], jws.signatures[index])
        algorithm
    }
/* (5)! */ require(verified.size == required.size && verified.toSet() == required) {
        "Expected one signature for each of $required, got $verified"
    }
    return jws.payload
}
// --8<-- [end:josef-mldsa-dual-verify]

/** What the vendor has after the examples' publish and sign steps. */
private class Vendor(
    val ecSigner: Signer,
    val mlDsaSigner: Signer,
    val publishedJwks: String,
    val release: ReleaseManifest,
    val signed: JwsGeneral<KidHeader, ReleaseManifest>,
    val json: String,
)

private suspend fun vendor(): Vendor {
    // --8<-- [start:josef-mldsa-dual-publish]
/* (1)! */ val ecSigner = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
    val mlDsaSigner = Signer.Ephemeral { mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_65 } }
    val jwks = JsonWebKeySet(
    /* (2)! */ listOf(ecSigner, mlDsaSigner).map { it.publicKey.jsonWebKey.copy(keyId = it.publicKey.thumbprintKid()) }
    )
/* (3)! */ val publishedJwks: String = joseCompliantSerializer.encodeToString(jwks)
    // --8<-- [end:josef-mldsa-dual-publish]

    // --8<-- [start:josef-mldsa-dual-sign]
    val release = ReleaseManifest(
        version = "4.2.0",
        sha256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    )
    val signers = listOf(ecSigner, mlDsaSigner)
    val signed: JwsGeneral<KidHeader, ReleaseManifest> = JwsSigner(signers).signGeneral(
        release,
    /* (1)! */ signers.map {
            JwsHeaderWrapped(KidHeader(it.signatureAlgorithm.toJwsAlgorithm(), it.publicKey.thumbprintKid()))
        },
    )
/* (2)! */ val json: String = joseCompliantSerializer.encodeToString(signed.raw)
    // --8<-- [end:josef-mldsa-dual-sign]

    return Vendor(ecSigner, mlDsaSigner, publishedJwks, release, signed, json)
}

/** Decodes the JWKS the vendor published, as a device does after fetching it. */
private fun Vendor.fetchedJwks(): JsonWebKeySet = joseCompliantSerializer.decodeFromString<JsonWebKeySet>(publishedJwks)

/** The vendor's ES384 signature on its own, as a flattened JWS. */
private fun Vendor.es384Only() = signed.toFlattened().single { it.header.algorithm == JwsAlgorithm.Signature.ES384 }

val DualSignedJwsExample by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installSupremeMlDsa()
    Signum.installJosefMlDsa()

    "The published JWKS" - {
        "holds an EC and an AKP JWK" {
            vendor().fetchedJwks().keys.map { it.type } shouldContainExactly listOf(JwkType.EC, JwkType.AKP)
        }
        "converts back to the vendor's public keys" {
            val vendor = vendor()
            vendor.fetchedJwks().keys.map { it.toPublicKey() } shouldContainExactly
                listOf(vendor.ecSigner.publicKey, vendor.mlDsaSigner.publicKey)
        }
        "holds no private EC key" { vendor().publishedJwks shouldNotContain "\"d\":" }
        "holds no private AKP key" { vendor().publishedJwks shouldNotContain "\"priv\":" }
    }

    "A release signed with ES384 and ML-DSA-65" - {
        "carries an ES384 and an ML-DSA-65 signature, in that order" {
            vendor().signed.headers.map { it.algorithm } shouldContainExactly
                listOf(JwsAlgorithm.Signature.ES384, JwsAlgorithm.Signature.ML_DSA_65)
        }
        "verifies under the dual-signature policy" {
            val vendor = vendor()
            verifyRelease(vendor.json, vendor.fetchedJwks()) shouldBe vendor.release
        }
        "carries a 96-byte ES384 signature" {
            vendor().signed.raw.signatureElements[0].plainSignature.size shouldBe 96
        }
        "carries a 3309-byte ML-DSA-65 signature" {
            vendor().signed.signatures[1].shouldBeInstanceOf<MlDsaSignature>().rawBytes.size shouldBe 3309
        }
        "serializes to more than 4 KB" { vendor().json.length shouldBeGreaterThan 4096 }
    }

    "A release stripped of its ML-DSA signature" - {
        "is rejected by the policy" {
            val vendor = vendor()
            val json = vendor.json
            val jwks = vendor.fetchedJwks()

            // --8<-- [start:josef-mldsa-dual-strip]
            val received = joseCompliantSerializer.decodeFromString<JwsGeneral.Raw>(json).typed<KidHeader, ReleaseManifest>()
        /* (1)! */ val stripped: JwsGeneral.Raw = received.toFlattened()
                .filter { it.header.algorithm == JwsAlgorithm.Signature.ES384 }
                .map { it.raw }
                .toGeneral()
        /* (2)! */ shouldThrowAny {
                verifyRelease(joseCompliantSerializer.encodeToString(stripped), jwks)
            }
            // --8<-- [end:josef-mldsa-dual-strip]
        }
        "still carries a genuine ES384 signature" {
            val vendor = vendor()
            val es384 = listOf(vendor.es384Only().raw).toGeneral().typed<KidHeader, ReleaseManifest>()
            JwsAlgorithm.Signature.ES384.verifierFor(vendor.ecSigner.publicKey)
                .verify(es384.signatureInputs.single(), es384.signatures.single()) shouldBe SignatureVerifier.Success
        }
    }

    "A release is rejected if it carries" - {
        "an ML-DSA signature by another key under the vendor's kid" {
            val vendor = vendor()
            val forger = Signer.Ephemeral { mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_65 } }
            val forged = JwsSigner(listOf(forger)).signFlattened(
                KidHeader(JwsAlgorithm.Signature.ML_DSA_65, vendor.mlDsaSigner.publicKey.thumbprintKid()),
                vendor.release,
            )
            val json = joseCompliantSerializer.encodeToString(listOf(vendor.es384Only().raw, forged.raw).toGeneral())
            shouldThrow<InvalidSignature> { verifyRelease(json, vendor.fetchedJwks()) }
        }
        "the ES384 signature twice and no ML-DSA signature" {
            val vendor = vendor()
            val es384 = vendor.es384Only().raw
            val json = joseCompliantSerializer.encodeToString(listOf(es384, es384).toGeneral())
            shouldThrow<IllegalArgumentException> { verifyRelease(json, vendor.fetchedJwks()) }
        }
        "an additional ML-DSA-87 signature" {
            val vendor = vendor()
            val other = Signer.Ephemeral { mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_87 } }
            val extra = JwsSigner(listOf(other)).signFlattened(
                KidHeader(other.signatureAlgorithm.toJwsAlgorithm(), other.publicKey.thumbprintKid()),
                vendor.release,
            )
            val json = joseCompliantSerializer.encodeToString(vendor.signed.raw.appendSignature(extra.raw))
            shouldThrow<IllegalArgumentException> { verifyRelease(json, vendor.fetchedJwks()) }
        }
    }
}
