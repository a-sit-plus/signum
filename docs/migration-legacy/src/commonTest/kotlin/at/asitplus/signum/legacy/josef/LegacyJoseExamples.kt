package at.asitplus.signum.legacy.josef

import at.asitplus.signum.indispensable.CryptoPublicKey
import at.asitplus.signum.indispensable.CryptoSignature
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.josef.*
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.supreme.sign.Signer
import at.asitplus.signum.supreme.signature
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.encodeToString
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.builtins.serializer
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

class LegacyJoseExamples {
    @Test
    fun headerShape() {
        // --8<-- [start:legacy-jws-header]
        /* (1)! */ val header = JwsHeader(
            keyId = "key-1",
            type = "JWT",
            algorithm = JwsAlgorithm.Signature.ES256,
            contentType = "application/json",
        )
        /* (2)! */ val algorithm: JwsAlgorithm = header.algorithm
        // --8<-- [end:legacy-jws-header]
        assertEquals(JwsAlgorithm.Signature.ES256, algorithm)
    }

    @Test
    fun signAndParse() = runTest {
        val signer = Signer.Ephemeral().getOrThrow()
        val header = JwsHeader(algorithm = JwsAlgorithm.Signature.ES256)
        val claims = "alice"
        val signatureInput = JwsSigned.prepareJwsSignatureInput(header, claims, String.serializer())
        val sign: suspend (ByteArray) -> ByteArray = { input -> signer.sign(input).signature.rawByteArray }

        // --8<-- [start:legacy-jws-sign]
        /* (1)! */ val rawSignature = sign(signatureInput)
        /* (2)! */ val signature = CryptoSignature.EC.fromRawBytes(ECCurve.SECP_256_R_1, rawSignature)
        /* (3)! */ val signed = JwsSigned(header, claims, signature, signatureInput)
        /* (4)! */ val compact: String = signed.serialize()
        // --8<-- [end:legacy-jws-sign]

        // --8<-- [start:legacy-jws-parse]
        /* (1)! */ val received = JwsSigned.deserialize(String.serializer(), compact).getOrThrow()
        /* (2)! */ val subject: String = received.payload
        // --8<-- [end:legacy-jws-parse]
        assertEquals("alice", subject)
        assertNotNull(received.signature)
    }

    @Test
    fun jwtAndJwkConversions() = runTest {
        val signer = Signer.Ephemeral().getOrThrow()
        val publicKey: CryptoPublicKey = signer.publicKey

        // --8<-- [start:legacy-jwt]
        /* (1)! */ val jwt = JsonWebToken(subject = "alice", issuer = "https://issuer.example")
        /* (2)! */ val claimsJson = joseCompliantSerializer.encodeToString(jwt)
        /* (3)! */ val parsedJwt: JsonWebToken = joseCompliantSerializer.decodeFromString(claimsJson)
        // --8<-- [end:legacy-jwt]

        // --8<-- [start:legacy-jwk]
        /* (1)! */ val jwk: JsonWebKey = publicKey.toJsonWebKey(keyId = "signing-key-1")
        /* (2)! */ val restored: CryptoPublicKey = jwk.toCryptoPublicKey().getOrThrow()
        // --8<-- [end:legacy-jwk]
        assertEquals("alice", parsedJwt.subject)
        assertEquals(publicKey, restored)
    }
}
