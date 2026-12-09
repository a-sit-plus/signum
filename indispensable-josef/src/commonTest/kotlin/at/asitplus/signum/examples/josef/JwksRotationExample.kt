package at.asitplus.signum.examples.josef

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.josef.*
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain

// --8<-- [start:josef-jwks-publish-helpers]
/** The RFC 7638 thumbprint is the bare digest of the JWK URI as returned by [JsonWebKey.jwkThumbprint]. */
fun PublicKey.thumbprintKid(): String =
/* (1)! */ jsonWebKey.jwkThumbprint.substringAfterLast(':')

fun JsonWebKeySet.select(keyId: String?): JsonWebKey =
/* (2)! */ requireNotNull(keys.firstOrNull { it.keyId == keyId }) { "Unknown kid: $keyId" }
// --8<-- [end:josef-jwks-publish-helpers]

private suspend fun rotationSigner(): Signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }

/** An issuer in the middle of a rotation: both keys are published, the new one signs. */
private class Rotation(val oldSigner: Signer, val newSigner: Signer) {
    val jwks = JsonWebKeySet(listOf(oldSigner.publicKey, newSigner.publicKey).map { it.jsonWebKey.copy(keyId = it.thumbprintKid()) })
    val published: String = joseCompliantSerializer.encodeToString(jwks)
    val kid: String = newSigner.publicKey.thumbprintKid()

    fun fetched(): JsonWebKeySet = joseCompliantSerializer.decodeFromString<JsonWebKeySet>(published)
}

private suspend fun rotation(): Rotation = Rotation(rotationSigner(), rotationSigner())

/** A compact token signed by [signer], with the signer's thumbprint as `kid`. */
private suspend fun signedToken(signer: Signer, subject: String = "alice"): String =
    JwsSigner(listOf(signer)).signCompact(
        AppHeader(JwsAlgorithm.Signature.ES384, keyId = signer.publicKey.thumbprintKid()),
        AppClaims(subject = subject),
    ).toString()

val JwksRotationExample by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installSupreme()

    "A published JWKS" - {
        "contains no symmetric or private key material" {
            val oldSigner = rotationSigner()
            val newSigner = rotationSigner()

            // --8<-- [start:josef-jwks-publish]
            val jwks = JsonWebKeySet(
            /* (1)! */ listOf(oldSigner.publicKey, newSigner.publicKey).map { it.jsonWebKey.copy(keyId = it.thumbprintKid()) }
            )
        /* (2)! */ val published: String = joseCompliantSerializer.encodeToString(jwks)
            // --8<-- [end:josef-jwks-publish]
            published shouldNotContain "\"k\":"
            published shouldNotContain "\"d\":"
        }
        "names each key by its thumbprint" {
            val rotation = rotation()
            rotation.jwks.keys.map { it.keyId } shouldBe
                listOf(rotation.oldSigner.publicKey.thumbprintKid(), rotation.newSigner.publicKey.thumbprintKid())
        }
        "holds EC public keys only" {
            rotation().jwks.keys.all { it.type == JwkType.EC && it.k == null } shouldBe true
        }
    }

    "A token signed with the new key" - {
        "carries the key's thumbprint as kid" {
            val newSigner = rotationSigner()

            // --8<-- [start:josef-jwks-sign]
        /* (1)! */ val kid = newSigner.publicKey.thumbprintKid()
            val token: String = JwsSigner(listOf(newSigner))
            /* (2)! */ .signCompact(AppHeader(JwsAlgorithm.Signature.ES384, keyId = kid), AppClaims(subject = "alice"))
                .toString()
            // --8<-- [end:josef-jwks-sign]
            newSigner.publicKey.jsonWebKey.jwkThumbprint shouldBe "urn:ietf:params:oauth:jwk-thumbprint:sha-256:$kid"
            JwsCompact<AppHeader, AppClaims>(token).header.keyId shouldBe kid
        }
        "verifies with the key its kid selects from the JWKS" {
            val rotation = rotation()
            val kid = rotation.kid
            val token = signedToken(rotation.newSigner)
            val published = rotation.published

            // --8<-- [start:josef-jwks-verify]
        /* (1)! */ val received = JwsCompact<AppHeader, AppClaims>(token)
        /* (2)! */ val fetched = joseCompliantSerializer.decodeFromString<JsonWebKeySet>(published)
        /* (3)! */ val key: JsonWebKey = fetched.select(received.header.keyId)
        /* (4)! */ JwsAlgorithm.Signature.ES384.verifierFor(key.toPublicKey())
                .verify(received.signatureInput, received.signature)
            // --8<-- [end:josef-jwks-verify]
            key.keyId shouldBe kid
            JwsAlgorithm.Signature.ES384.verifierFor(key.toPublicKey())
                .verify(received.signatureInput, received.signature) shouldBe SignatureVerifier.Success
        }
        "carries its payload" {
            val rotation = rotation()
            JwsCompact<AppHeader, AppClaims>(signedToken(rotation.newSigner)).payload.subject shouldBe "alice"
        }
        "fails verification with the old key" {
            val rotation = rotation()
            // The right kid with the wrong key's signature does not verify.
            val swapped = JwsCompact<AppHeader, AppClaims>(signedToken(rotation.newSigner))
            shouldThrow<InvalidSignature> {
                JwsAlgorithm.Signature.ES384.verifierFor(rotation.fetched().select(rotation.oldSigner.publicKey.thumbprintKid()).toPublicKey())
                    .verify(swapped.signatureInput, swapped.signature)
            }
        }
    }

    "Selecting a key from the JWKS fails for" - {
        "a token signed with a key that was never published" {
            val fetched = rotation().fetched()
            // A token signed with a key that was never published carries an unknown kid.
            val strangerToken = signedToken(rotationSigner(), subject = "mallory")
            shouldThrow<IllegalArgumentException> {
                fetched.select(JwsCompact<AppHeader, AppClaims>(strangerToken).header.keyId)
            }
        }
        "a missing kid" {
            val fetched = rotation().fetched()
            shouldThrow<IllegalArgumentException> { fetched.select(null) }
        }
    }

    "Key rotation" - {
        "keeps tokens signed with the old key valid until the old key is removed" {
            val rotation = rotation()
            val old = JwsCompact<AppHeader, AppClaims>(signedToken(rotation.oldSigner))
            JwsAlgorithm.Signature.ES384.verifierFor(rotation.jwks.select(old.header.keyId).toPublicKey())
                .verify(old.signatureInput, old.signature) shouldBe SignatureVerifier.Success
        }
        "rejects tokens signed with the old key once it is removed" {
            val rotation = rotation()
            val jwks = rotation.jwks
            val kid = rotation.kid
            val oldToken = signedToken(rotation.oldSigner)

            // --8<-- [start:josef-jwks-rotate]
        /* (1)! */ val rotated = JsonWebKeySet(jwks.keys.filter { it.keyId == kid })
            // --8<-- [end:josef-jwks-rotate]
            shouldThrow<IllegalArgumentException> {
                rotated.select(JwsCompact<AppHeader, AppClaims>(oldToken).header.keyId)
            }
        }
        "keeps finding the key of tokens signed with the new key" {
            val rotation = rotation()
            val rotated = JsonWebKeySet(rotation.jwks.keys.filter { it.keyId == rotation.kid })
            val received = JwsCompact<AppHeader, AppClaims>(signedToken(rotation.newSigner))
            rotated.select(received.header.keyId).keyId shouldBe rotation.kid
        }
    }
}
