package at.asitplus.signum.examples.josef

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.io.InstantLongSerializer
import at.asitplus.signum.indispensable.josef.*
import at.asitplus.signum.indispensable.josef.io.JwtAudienceSerializer
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupreme
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

// --8<-- [start:josef-jwt-claims]
@Serializable
data class AppClaims(
    @SerialName("iss") override val issuer: String? = null,
    @SerialName("sub") override val subject: String? = null,
/* (1)! */ @SerialName("aud") @Serializable(with = JwtAudienceSerializer::class) override val audience: List<String>? = null,
/* (2)! */ @SerialName("nbf") @Serializable(with = InstantLongSerializer::class) override val notBefore: Instant? = null,
    @SerialName("iat") @Serializable(with = InstantLongSerializer::class) override val issuedAt: Instant? = null,
    @SerialName("exp") @Serializable(with = InstantLongSerializer::class) override val expiration: Instant? = null,
    @SerialName("jti") override val jwtId: String? = null,
/* (3)! */ val scope: String? = null,
) : JwtPayload
// --8<-- [end:josef-jwt-claims]

val JwtExample by testSuite {
    Signum.installSupreme()

    test("issue and verify a JWT") {
        val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
        val publicKey = signer.publicKey
        val issuedAt = Instant.fromEpochSeconds(1_700_000_000)

        // --8<-- [start:josef-jwt-issue]
    /* (1)! */ val jwsSigner = JwsSigner(listOf(signer))
        val jwt: JwsCompact<AppHeader, AppClaims> = jwsSigner.signCompact(
        /* (2)! */ AppHeader(algorithm = JwsAlgorithm.Signature.ES384, keyId = "jwt-key-1", type = "JWT", tenant = "acme"),
        /* (3)! */ AppClaims(
                issuer = "https://issuer.example",
                subject = "alice",
                audience = listOf("https://api.example"),
            /* (4)! */ issuedAt = issuedAt,
                expiration = issuedAt + 3600.seconds,
                scope = "read",
            ),
        )
    /* (5)! */ val token: String = jwt.toString()
        // --8<-- [end:josef-jwt-issue]
        token.count { it == '.' } shouldBe 2

        val now = issuedAt + 60.seconds
        // --8<-- [start:josef-jwt-verify]
    /* (1)! */ val received = JwsCompact<AppHeader, AppClaims>(token)
    /* (2)! */ require(received.header.algorithm == JwsAlgorithm.Signature.ES384) { "Unexpected algorithm" }
    /* (3)! */ val verifier = JwsAlgorithm.Signature.ES384.verifierFor(publicKey)
    /* (4)! */ verifier.verify(received.signatureInput, received.signature)

        val expiration = received.payload.expiration
    /* (5)! */ val stillValid = expiration != null && now < expiration
        // --8<-- [end:josef-jwt-verify]
        stillValid shouldBe true
        received.header.tenant shouldBe "acme"
        received.header.type shouldBe "JWT"
        received.payload.subject shouldBe "alice"
        received.payload.scope shouldBe "read"
        received.payload.issuedAt shouldBe issuedAt
        received.payload.audience shouldBe listOf("https://api.example")
        // A single audience goes on the wire as a plain string.
        JwsCompact.Raw(token).plainPayload.decodeToString() shouldContain "\"aud\":\"https://api.example\""
        verifier.verify(received.signatureInput, received.signature) shouldBe SignatureVerifier.Success

        // Tampered payload: same header and signature, different claims.
        val parts = token.split('.')
        val forgedClaims = JwsCompact.Raw(token).plainPayload.decodeToString().replace("alice", "mallory")
        val forged = JwsCompact<AppHeader, AppClaims>(
            parts[0] + "." + forgedClaims.encodeToByteArray().toBase64Url() + "." + parts[2]
        )
        forged.payload.subject shouldBe "mallory"
        shouldThrow<InvalidSignature> { verifier.verify(forged.signatureInput, forged.signature) }

        // A different key does not verify either.
        val otherVerifier = JwsAlgorithm.Signature.ES384.verifierFor(Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }.publicKey)
        shouldThrow<InvalidSignature> { otherVerifier.verify(received.signatureInput, received.signature) }

        // Expired once the clock passes `exp`.
        val later = issuedAt + 2.hours
        (expiration != null && later < expiration) shouldBe false
    }
}

@OptIn(kotlin.io.encoding.ExperimentalEncodingApi::class)
internal fun ByteArray.toBase64Url(): String =
    kotlin.io.encoding.Base64.UrlSafe.withPadding(kotlin.io.encoding.Base64.PaddingOption.ABSENT).encode(this)
