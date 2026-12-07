package at.asitplus.signum.examples.josef

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.josef.*
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.symmetric.randomKey
import at.asitplus.signum.supreme.installSupreme
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldStartWith
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.Transient

// --8<-- [start:josef-jws-custom-header]
@Serializable
data class AppHeader(
    @SerialName("alg") override val algorithm: JwsAlgorithm,
    @SerialName("kid") override val keyId: String? = null,
    @SerialName("typ") override val type: String? = null,
/* (1)! */ val tenant: String? = null,
) : JwsHeader {
    /* (2)! */
    @Transient override val contentType: String? = null
    @Transient override val certificateChain: CertificateChain? = null
    @Transient override val jsonWebKey: JsonWebKey? = null
    @Transient override val jsonWebKeySetUrl: String? = null
    @Transient override val certificateUrl: String? = null
    @Transient override val certificateSha1Thumbprint: ByteArray? = null
    @Transient override val certificateSha256Thumbprint: ByteArray? = null
    @Transient override val crit: List<String>? = null
}
// --8<-- [end:josef-jws-custom-header]

/**
 * The example key of RFC 7517 Appendix A.1, with the `use` and `kid` its publisher gave it. It is a P-256 key because
 * that is what the RFC published: a received key is on whatever curve its publisher chose.
 */
private const val receivedJwk = """{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",""" +
        """"y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM","use":"enc","kid":"1"}"""

private const val receivedJwe =
    "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0." +
            "6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ." +
            "AxY8DCtDaGlsbGljb3RoZQ." +
            "KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY." +
            "U0m_YmjN04DJvceFICbCVQ"

val JoseExamples by testSuite {
    Signum.installSupreme()

    test("JWK from a Signum key and back") {
        val publicKey: PublicKey = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }.publicKey

        // --8<-- [start:josef-jwk-from-key]
    /* (1)! */ val jwk: JsonWebKey = publicKey.jsonWebKey.copy(keyId = "signing-key-1")
        // --8<-- [end:josef-jwk-from-key]
        jwk.type shouldBe JwkType.EC
        jwk.keyId shouldBe "signing-key-1"
        jwk.curve shouldBe ECCurve.SECP_384_R_1
        jwk.x?.size shouldBe 48
        jwk.y?.size shouldBe 48

        // --8<-- [start:josef-jwk-to-key]
        val restored: PublicKey = jwk.toPublicKey()
    /* (1)! */ val restoredKeyId: String? = restored.jwkId
        // --8<-- [end:josef-jwk-to-key]
        restored shouldBe publicKey
        restoredKeyId shouldBe "signing-key-1"
        publicKey.jsonWebKey.keyId shouldBe null
    }

    test("a key decoded from a JWK keeps the JWK") {
        val received: JsonWebKey = joseCompliantSerializer.decodeFromString(receivedJwk)

        // --8<-- [start:josef-jwk-retained]
        val publicKey: PublicKey = received.toPublicKey()
    /* (1)! */ val forwarded: JsonWebKey = publicKey.jsonWebKey
        // --8<-- [end:josef-jwk-retained]
        forwarded shouldBeSameInstanceAs received
        forwarded.publicKeyUse shouldBe "enc"
        joseCompliantSerializer.encodeToString(forwarded) shouldBe joseCompliantSerializer.encodeToString(received)
    }

    test("JWK thumbprint") {
        val publicKey: PublicKey = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }.publicKey

        // --8<-- [start:josef-jwk-thumbprint]
        val jwk = publicKey.jsonWebKey.copy(keyId = "signing-key-1")
    /* (1)! */ val thumbprint: String = jwk.jwkThumbprint
    /* (2)! */ val kid: String = thumbprint.substringAfterLast(':')
        // --8<-- [end:josef-jwk-thumbprint]
        thumbprint shouldStartWith "urn:ietf:params:oauth:jwk-thumbprint:sha-256:"
        kid.length shouldBe 43 // unpadded base64url of a SHA-256 digest
        // the thumbprint covers the required members only: key ID and other metadata are irrelevant
        publicKey.jsonWebKey.copy(keyId = "something-else").jwkThumbprint shouldBe thumbprint
        jwk.toMinimalJsonWebKey().jwkThumbprint shouldBe thumbprint
    }

    test("symmetric JWK") {
        // --8<-- [start:josef-jwk-symmetric]
        val key = SymmetricEncryptionAlgorithm.AES_128.WRAP.RFC3394.randomKey()
    /* (1)! */ val jwk: JsonWebKey = key.toJsonWebKey("wrap-key-1", "wrapKey", "unwrapKey")
        val restored = jwk.toSymmetricKey()
        // --8<-- [end:josef-jwk-symmetric]
        jwk.type shouldBe JwkType.SYM
        jwk.algorithm shouldBe JweAlgorithm.A128KW
        jwk.k?.size shouldBe 16
        restored.algorithm shouldBe key.algorithm
        jwk.keyOperations shouldBe setOf("wrapKey", "unwrapKey")
        restored.toJsonWebKey("wrap-key-1", "wrapKey", "unwrapKey").k shouldBe jwk.k
    }

    test("algorithm mapping") {
        // --8<-- [start:josef-alg-mapping]
        val jws: JwsAlgorithm.Signature = JwsAlgorithm.Signature.ES384
    /* (1)! */ val signum = jws.algorithm
        val backAgain: JwsAlgorithm = signum.toJwsAlgorithm()

    /* (2)! */ val onTheWire = joseCompliantSerializer.encodeToString(JwsAlgorithmSerializer, jws)
        val parsed = joseCompliantSerializer.decodeFromString(JwsAlgorithmSerializer, onTheWire)

        val keyWrap: JweAlgorithm = SymmetricEncryptionAlgorithm.AES_128.WRAP.RFC3394.toJweKwAlgorithm()
        // --8<-- [end:josef-alg-mapping]
        jws.identifier shouldBe "ES384"
        backAgain shouldBe jws
        onTheWire shouldBe "\"ES384\""
        parsed shouldBe jws
        keyWrap shouldBe JweAlgorithm.A128KW
        (jws in JwsAlgorithm.entries) shouldBe true
    }

    test("parsing, typing and converting JWS") {
        val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
        val token = JwsSigner(listOf(signer))
            .signCompact(AppHeader(JwsAlgorithm.Signature.ES384, "k1"), AppClaims(subject = "alice"))
            .toString()
        val flattenedJson = joseCompliantSerializer.encodeToString(
            JwsSigner(listOf(signer))
                .signFlattened(AppHeader(JwsAlgorithm.Signature.ES384, "k1"), AppClaims(subject = "alice")).raw
        )

        // --8<-- [start:josef-jws-raw-parse]
    /* (1)! */ val raw = JwsCompact.Raw(token)
        val protectedHeaderJson: String = raw.plainProtectedHeader.decodeToString()
        val payloadJson: String = raw.plainPayload.decodeToString()

    /* (2)! */ val received: JwsRaw = joseCompliantSerializer.decodeFromString(JwsRaw.serializer(), flattenedJson)
        val shape = when (received) {
            is JwsCompact.Raw -> "compact"
            is JwsFlattened.Raw -> "flattened"
            is JwsGeneral.Raw -> "general"
        }
        // --8<-- [end:josef-jws-raw-parse]
        protectedHeaderJson shouldBe """{"alg":"ES384","kid":"k1"}"""
        payloadJson shouldBe """{"sub":"alice"}"""
        shape shouldBe "flattened"
        raw.toString() shouldBe token

        // --8<-- [start:josef-jws-typed]
    /* (1)! */ val typed: JwsCompact<AppHeader, AppClaims> = raw.typed()
        val header: AppHeader = typed.header
        val claims: AppClaims = typed.payload
        // --8<-- [end:josef-jws-typed]
        header.keyId shouldBe "k1"
        claims.subject shouldBe "alice"
        (typed.raw === raw) shouldBe true
        JwsCompact<AppHeader, AppClaims>(token) shouldBe typed
        typed.toString() shouldBe token

        // --8<-- [start:josef-jws-convert]
    /* (1)! */ val flattened: JwsFlattened<AppHeader, AppClaims> = typed.toFlattened()
        val general: JwsGeneral<AppHeader, AppClaims> =
            listOf(flattened.raw).toGeneral().typed<AppHeader, AppClaims>()
        val compact: JwsCompact<AppHeader, AppClaims> = flattened.toCompact()
        // --8<-- [end:josef-jws-convert]
        compact shouldBe typed
        compact.toString() shouldBe token
        flattened.signatureInput shouldBe typed.signatureInput
        general.signatureInputs.single() shouldBe typed.signatureInput
        general.toFlattened().single() shouldBe flattened
    }

    test("signing a compact JWS") {
        val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }

        // --8<-- [start:josef-jws-sign-minimal]
    /* (1)! */ val jwsSigner = JwsSigner(listOf(signer))
        val jws: JwsCompact<AppHeader, AppClaims> = jwsSigner.signCompact(
        /* (2)! */ AppHeader(algorithm = JwsAlgorithm.Signature.ES384, tenant = "acme"),
        /* (3)! */ AppClaims(subject = "alice"),
        )
    /* (4)! */ val compactString: String = jws.toString()
        // --8<-- [end:josef-jws-sign-minimal]
        JwsCompact<AppHeader, AppClaims>(compactString) shouldBe jws
        jws.header.tenant shouldBe "acme"
        jws.payload.subject shouldBe "alice"
        JwsAlgorithm.Signature.ES384.verifierFor(signer.publicKey)
            .verify(jws.signatureInput, jws.signature) shouldBe SignatureVerifier.Success
    }

    test("JWKS serialization") {
        val keys = List(2) { Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }.publicKey }.mapIndexed { index, key ->
            key.jsonWebKey.copy(keyId = "key-$index")
        }

        // --8<-- [start:josef-jwks-serialize]
        val jwks = JsonWebKeySet(keys)
        val json: String = joseCompliantSerializer.encodeToString(jwks)
        val parsed: JsonWebKeySet = joseCompliantSerializer.decodeFromString(json)
        // --8<-- [end:josef-jwks-serialize]
        json shouldStartWith """{"keys":[{"""
        parsed shouldBe jwks
        parsed.keys.map { it.keyId } shouldBe listOf("key-0", "key-1")
        parsed.keys.all { it.k == null } shouldBe true
    }

    test("JWE parsing") {
        // --8<-- [start:josef-jwe-parse]
    /* (1)! */ val jwe: JweEncrypted = JweEncrypted.deserialize(receivedJwe)
        val algorithm: JweAlgorithm? = jwe.header.algorithm
        val encryption: JweEncryption? = jwe.header.encryption
        val ciphertext: ByteArray = jwe.ciphertext
        // --8<-- [end:josef-jwe-parse]
        algorithm shouldBe JweAlgorithm.A128KW
        encryption shouldBe JweEncryption.A128CBC_HS256
        ciphertext.size shouldBe 32
        jwe.shouldBeInstanceOf<JweEncrypted>().serialize() shouldBe receivedJwe
    }
}
