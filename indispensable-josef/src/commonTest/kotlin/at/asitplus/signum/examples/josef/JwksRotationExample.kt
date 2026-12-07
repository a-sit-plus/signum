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
import de.infix.testBalloon.framework.core.testSuite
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

val JwksRotationExample by testSuite {
    Signum.installSupreme()

    test("publish, select by kid and rotate") {
        val oldSigner = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
        val newSigner = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }

        // --8<-- [start:josef-jwks-publish]
        val jwks = JsonWebKeySet(
        /* (1)! */ listOf(oldSigner.publicKey, newSigner.publicKey).map { it.jsonWebKey.copy(keyId = it.thumbprintKid()) }
        )
    /* (2)! */ val published: String = joseCompliantSerializer.encodeToString(jwks)
        // --8<-- [end:josef-jwks-publish]
        jwks.keys.map { it.keyId } shouldBe listOf(oldSigner.publicKey.thumbprintKid(), newSigner.publicKey.thumbprintKid())
        jwks.keys.all { it.type == JwkType.EC && it.k == null } shouldBe true
        published shouldNotContain "\"k\":"
        published shouldNotContain "\"d\":"

        // --8<-- [start:josef-jwks-sign]
    /* (1)! */ val kid = newSigner.publicKey.thumbprintKid()
        val token: String = JwsSigner(listOf(newSigner))
        /* (2)! */ .signCompact(AppHeader(JwsAlgorithm.Signature.ES384, keyId = kid), AppClaims(subject = "alice"))
            .toString()
        // --8<-- [end:josef-jwks-sign]
        newSigner.publicKey.jsonWebKey.jwkThumbprint shouldBe "urn:ietf:params:oauth:jwk-thumbprint:sha-256:$kid"

        // --8<-- [start:josef-jwks-verify]
    /* (1)! */ val received = JwsCompact<AppHeader, AppClaims>(token)
    /* (2)! */ val fetched = joseCompliantSerializer.decodeFromString<JsonWebKeySet>(published)
    /* (3)! */ val key: JsonWebKey = fetched.select(received.header.keyId)
    /* (4)! */ JwsAlgorithm.Signature.ES384.verifierFor(key.toPublicKey())
            .verify(received.signatureInput, received.signature)
        // --8<-- [end:josef-jwks-verify]
        received.payload.subject shouldBe "alice"
        key.keyId shouldBe kid
        JwsAlgorithm.Signature.ES384.verifierFor(key.toPublicKey())
            .verify(received.signatureInput, received.signature) shouldBe SignatureVerifier.Success

        // A token signed with a key that was never published carries an unknown kid.
        val strangerSigner = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
        val strangerToken = JwsSigner(listOf(strangerSigner)).signCompact(
            AppHeader(JwsAlgorithm.Signature.ES384, keyId = strangerSigner.publicKey.thumbprintKid()),
            AppClaims(subject = "mallory"),
        ).toString()
        shouldThrow<IllegalArgumentException> {
            fetched.select(JwsCompact<AppHeader, AppClaims>(strangerToken).header.keyId)
        }
        shouldThrow<IllegalArgumentException> { fetched.select(null) }

        // The right kid with the wrong key's signature does not verify.
        val swapped = JwsCompact<AppHeader, AppClaims>(token)
        shouldThrow<InvalidSignature> {
            JwsAlgorithm.Signature.ES384.verifierFor(fetched.select(oldSigner.publicKey.thumbprintKid()).toPublicKey())
                .verify(swapped.signatureInput, swapped.signature)
        }

        // --8<-- [start:josef-jwks-rotate]
    /* (1)! */ val rotated = JsonWebKeySet(jwks.keys.filter { it.keyId == kid })
        // --8<-- [end:josef-jwks-rotate]
        val oldToken = JwsSigner(listOf(oldSigner)).signCompact(
            AppHeader(JwsAlgorithm.Signature.ES384, keyId = oldSigner.publicKey.thumbprintKid()),
            AppClaims(subject = "alice"),
        ).toString()
        // before rotation completes, tokens from the old key still verify
        JwsCompact<AppHeader, AppClaims>(oldToken).let { old ->
            JwsAlgorithm.Signature.ES384.verifierFor(jwks.select(old.header.keyId).toPublicKey())
                .verify(old.signatureInput, old.signature) shouldBe SignatureVerifier.Success
        }
        // afterwards they are rejected, new tokens still verify
        shouldThrow<IllegalArgumentException> {
            rotated.select(JwsCompact<AppHeader, AppClaims>(oldToken).header.keyId)
        }
        rotated.select(received.header.keyId).keyId shouldBe kid
    }
}
