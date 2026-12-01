package at.asitplus.signum.legacy.josef

import at.asitplus.signum.indispensable.CryptoPublicKey
import at.asitplus.signum.indispensable.josef.*
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.supreme.sign.Signer
import at.asitplus.signum.supreme.signature
import io.kotest.matchers.shouldBe
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlin.test.Test

class LegacyJoseExamples {
    @Test
    fun headerShape() {
        // --8<-- [start:legacy-jws-header]
        /* (1)! */ val header = JwsHeader(
            algorithm = JwsAlgorithm.Signature.ES256,
            keyId = "key-1",
            type = "JWT",
        )
        // --8<-- [end:legacy-jws-header]
        header.keyId shouldBe "key-1"
    }

    @Test
    fun jwtClaims() {
        // --8<-- [start:legacy-jwt]
        /* (1)! */ val claims = JsonWebToken(issuer = "https://issuer.example", subject = "alice")
        /* (2)! */ val json = joseCompliantSerializer.encodeToString(claims)
        /* (3)! */ val parsed: JsonWebToken = joseCompliantSerializer.decodeFromString(json)
        // --8<-- [end:legacy-jwt]
        parsed shouldBe claims
    }

    @Test
    fun signAndParse() = runTest {
        val signer = Signer.Ephemeral { ec { } }.getOrThrow()
        val header = JwsHeader(algorithm = JwsAlgorithm.Signature.ES256, keyId = "key-1", type = "JWT")
        val claims = JsonWebToken(issuer = "https://issuer.example", subject = "alice")

        // --8<-- [start:legacy-jws-sign]
        /* (1)! */ val sign: suspend (ByteArray) -> ByteArray = { input -> signer.sign(input).signature.rawByteArray }
        /* (2)! */ val jws: JwsCompactTyped<JsonWebToken> = JwsTyped(
            protectedHeader = header,
            payload = claims,
            signer = sign,
        )
        /* (3)! */ val compact: String = jws.toString()
        // --8<-- [end:legacy-jws-sign]

        // --8<-- [start:legacy-jws-parse]
        /* (1)! */ val received: JwsCompactTyped<JsonWebToken> = JwsTyped(compact)
        /* (2)! */ val keyId = received.jws.jwsHeader.keyId
        /* (3)! */ val subject = received.payload.subject
        // --8<-- [end:legacy-jws-parse]
        keyId shouldBe "key-1"
        subject shouldBe "alice"
    }

    @Test
    fun jwkConversions() = runTest {
        val publicKey: CryptoPublicKey = Signer.Ephemeral { ec { } }.getOrThrow().publicKey

        // --8<-- [start:legacy-jwk]
        /* (1)! */ val jwk: JsonWebKey = publicKey.toJsonWebKey(keyId = "signing-key-1")
        /* (2)! */ val restored: CryptoPublicKey = jwk.toCryptoPublicKey().getOrThrow()
        /* (3)! */ val keyId: String? = restored.jwkId
        // --8<-- [end:legacy-jwk]
        restored shouldBe publicKey
        keyId shouldBe "signing-key-1"
    }
}
