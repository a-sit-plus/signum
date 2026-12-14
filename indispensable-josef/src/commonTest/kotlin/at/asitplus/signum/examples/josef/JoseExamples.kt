package at.asitplus.signum.examples.josef

import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.josef.*
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.pki.CertificateChainBytes
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.symmetric.randomKey
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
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
    @Transient override val certificateChain: CertificateChainBytes? = null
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

private suspend fun es384Signer(): Signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }

private suspend fun es384PublicKey(): PublicKey = es384Signer().publicKey

private fun receivedKey(): JsonWebKey = joseCompliantSerializer.decodeFromString(receivedJwk)

@OptIn(SecretExposure::class)
private suspend fun wrapKeyJwk(): JsonWebKey =
    SymmetricEncryptionAlgorithm.AES_128.WRAP.RFC3394.randomKey().toJsonWebKey("wrap-key-1", "wrapKey", "unwrapKey")

/** The same claims signed by the same key, once as a compact token and once as flattened JSON. */
private class SignedJws(val token: String, val flattenedJson: String)

private suspend fun signedJws(): SignedJws {
    val signer = es384Signer()
    val token = JwsSigner(listOf(signer))
        .signCompact(AppHeader(JwsAlgorithm.Signature.ES384, "k1"), AppClaims(subject = "alice"))
        .toString()
    val flattenedJson = joseCompliantSerializer.encodeToString(
        JwsSigner(listOf(signer))
            .signFlattened(AppHeader(JwsAlgorithm.Signature.ES384, "k1"), AppClaims(subject = "alice")).raw
    )
    return SignedJws(token, flattenedJson)
}

private suspend fun signedMinimal(signer: Signer): JwsCompact<AppHeader, AppClaims> =
    JwsSigner(listOf(signer)).signCompact(
        AppHeader(algorithm = JwsAlgorithm.Signature.ES384, tenant = "acme"),
        AppClaims(subject = "alice"),
    )

private suspend fun twoKeys(): List<JsonWebKey> =
    List(2) { es384PublicKey() }.mapIndexed { index, key -> key.jsonWebKey.copy(keyId = "key-$index") }

val JoseExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installSupreme()

    "A JWK from a Signum key" - {
        "carries the key ID it was given" {
            val publicKey: PublicKey = es384PublicKey()

            // --8<-- [start:josef-jwk-from-key]
        /* (1)! */ val jwk: JsonWebKey = publicKey.jsonWebKey.copy(keyId = "signing-key-1")
            // --8<-- [end:josef-jwk-from-key]
            jwk.keyId shouldBe "signing-key-1"
        }
        "is an EC JWK on the key's curve with 48-byte coordinates" {
            val jwk = es384PublicKey().jsonWebKey
            jwk.type shouldBe JwkType.EC
            jwk.curve shouldBe JwkCurve.P384
            jwk.x?.size shouldBe 48
            jwk.y?.size shouldBe 48
        }
        "converts back to the same public key, which keeps the key ID" {
            val publicKey: PublicKey = es384PublicKey()
            val jwk: JsonWebKey = publicKey.jsonWebKey.copy(keyId = "signing-key-1")

            // --8<-- [start:josef-jwk-to-key]
            val restored: PublicKey = jwk.toPublicKey()
        /* (1)! */ val restoredKeyId: String? = restored.jwkId
            // --8<-- [end:josef-jwk-to-key]
            restored shouldBe publicKey
            restoredKeyId shouldBe "signing-key-1"
        }
        "leaves the source key without a key ID" {
            val publicKey: PublicKey = es384PublicKey()
            publicKey.jsonWebKey.copy(keyId = "signing-key-1").keyId shouldBe "signing-key-1"
            publicKey.jsonWebKey.keyId shouldBe null
        }
    }

    "A key decoded from a JWK" - {
        "keeps the received JWK" {
            val received: JsonWebKey = receivedKey()

            // --8<-- [start:josef-jwk-retained]
            val publicKey: PublicKey = received.toPublicKey()
        /* (1)! */ val forwarded: JsonWebKey = publicKey.jsonWebKey
            // --8<-- [end:josef-jwk-retained]
            forwarded shouldBeSameInstanceAs received
        }
        "keeps the received key use" {
            receivedKey().toPublicKey().jsonWebKey.publicKeyUse shouldBe "enc"
        }
        "re-encodes to the received JSON" {
            val received = receivedKey()
            joseCompliantSerializer.encodeToString(received.toPublicKey().jsonWebKey) shouldBe
                joseCompliantSerializer.encodeToString(received)
        }
    }

    "A JWK thumbprint" - {
        "is a SHA-256 thumbprint URN whose digest is a 43-character kid" {
            val publicKey: PublicKey = es384PublicKey()

            // --8<-- [start:josef-jwk-thumbprint]
            val jwk = publicKey.jsonWebKey.copy(keyId = "signing-key-1")
        /* (1)! */ val thumbprint: String = jwk.jwkThumbprint
        /* (2)! */ val kid: String = thumbprint.substringAfterLast(':')
            // --8<-- [end:josef-jwk-thumbprint]
            thumbprint shouldStartWith "urn:ietf:params:oauth:jwk-thumbprint:sha-256:"
            kid.length shouldBe 43 // unpadded base64url of a SHA-256 digest
        }
        "does not depend on the key ID" {
            val publicKey: PublicKey = es384PublicKey()
            publicKey.jsonWebKey.copy(keyId = "something-else").jwkThumbprint shouldBe
                publicKey.jsonWebKey.copy(keyId = "signing-key-1").jwkThumbprint
        }
        "covers the required members only" {
            val jwk = es384PublicKey().jsonWebKey.copy(keyId = "signing-key-1")
            jwk.toMinimalJsonWebKey().jwkThumbprint shouldBe jwk.jwkThumbprint
        }
    }

    "A symmetric JWK" - {
        "converts back to a key with the same algorithm and key bytes" {
            // --8<-- [start:josef-jwk-symmetric]
            val key = SymmetricEncryptionAlgorithm.AES_128.WRAP.RFC3394.randomKey()
        /* (1)! */ val jwk: JsonWebKey = @OptIn(SecretExposure::class) key.toJsonWebKey("wrap-key-1", "wrapKey", "unwrapKey")
            val restored = jwk.toSymmetricKey()
            // --8<-- [end:josef-jwk-symmetric]
            restored.algorithm shouldBe key.algorithm
            (@OptIn(SecretExposure::class) restored.toJsonWebKey("wrap-key-1", "wrapKey", "unwrapKey")).k shouldBe jwk.k
        }
        "has the symmetric key type" { wrapKeyJwk().type shouldBe JwkType.SYM }
        "names the A128KW algorithm" { wrapKeyJwk().algorithm shouldBe JweAlgorithm.A128KW }
        "carries the 16 key bytes" { wrapKeyJwk().k?.size shouldBe 16 }
        "carries the given key operations" { wrapKeyJwk().keyOperations shouldBe setOf("wrapKey", "unwrapKey") }
    }

    "Algorithm mapping" - {
        "round-trips ES384 through Signum and JSON and maps AES-128 key wrap to A128KW" {
            // --8<-- [start:josef-alg-mapping]
            val jws: JwsAlgorithm.Signature = JwsAlgorithm.Signature.ES384
        /* (1)! */ val signum = jws.algorithm
            val backAgain: JwsAlgorithm = signum.toJwsAlgorithm()

        /* (2)! */ val onTheWire = joseCompliantSerializer.encodeToString(JwsAlgorithmSerializer, jws)
            val parsed = joseCompliantSerializer.decodeFromString(JwsAlgorithmSerializer, onTheWire)

            val keyWrap: JweAlgorithm = SymmetricEncryptionAlgorithm.AES_128.WRAP.RFC3394.toJweKwAlgorithm()
            // --8<-- [end:josef-alg-mapping]
            backAgain shouldBe jws
            onTheWire shouldBe "\"ES384\""
            parsed shouldBe jws
            keyWrap shouldBe JweAlgorithm.A128KW
        }
        "gives ES384 the identifier ES384" { JwsAlgorithm.Signature.ES384.identifier shouldBe "ES384" }
        "decodes ES384 to the built-in constant" {
            joseCompliantSerializer.decodeFromString(JwsAlgorithmSerializer, "\"ES384\"") shouldBe
                JwsAlgorithm.Signature.ES384
        }
    }

    "A raw JWS" - {
        "parses into its protected header, payload and serialization shape" {
            val signed = signedJws()
            val token = signed.token
            val flattenedJson = signed.flattenedJson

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
        }
        "serializes to the received token" {
            val token = signedJws().token
            JwsCompact.Raw(token).toString() shouldBe token
        }
    }

    "A typed compact JWS" - {
        "exposes the typed header and payload" {
            val raw = JwsCompact.Raw(signedJws().token)

            // --8<-- [start:josef-jws-typed]
        /* (1)! */ val typed: JwsCompact<AppHeader, AppClaims> = raw.typed()
            val header: AppHeader = typed.header
            val claims: AppClaims = typed.payload
            // --8<-- [end:josef-jws-typed]
            header.keyId shouldBe "k1"
            claims.subject shouldBe "alice"
        }
        "wraps the raw JWS it was typed from" {
            val raw = JwsCompact.Raw(signedJws().token)
            (raw.typed<AppHeader, AppClaims>().raw === raw) shouldBe true
        }
        "equals the JWS parsed from the token" {
            val token = signedJws().token
            JwsCompact<AppHeader, AppClaims>(token) shouldBe JwsCompact.Raw(token).typed<AppHeader, AppClaims>()
        }
        "serializes to the token" {
            val token = signedJws().token
            JwsCompact.Raw(token).typed<AppHeader, AppClaims>().toString() shouldBe token
        }
    }

    "A compact JWS converted to the other serializations" - {
        "converts through the flattened and general serializations back to the same JWS" {
            val token = signedJws().token
            val typed: JwsCompact<AppHeader, AppClaims> = JwsCompact.Raw(token).typed()

            // --8<-- [start:josef-jws-convert]
        /* (1)! */ val flattened: JwsFlattened<AppHeader, AppClaims> = typed.toFlattened()
            val general: JwsGeneral<AppHeader, AppClaims> =
                listOf(flattened.raw).toGeneral().typed<AppHeader, AppClaims>()
            val compact: JwsCompact<AppHeader, AppClaims> = flattened.toCompact()
            // --8<-- [end:josef-jws-convert]
            compact shouldBe typed
            compact.toString() shouldBe token
            general.toFlattened().single() shouldBe flattened
        }
        "keeps the signature input when flattened" {
            val typed = JwsCompact.Raw(signedJws().token).typed<AppHeader, AppClaims>()
            typed.toFlattened().signatureInput shouldBe typed.signatureInput
        }
        "keeps the signature input in the general serialization" {
            val typed = JwsCompact.Raw(signedJws().token).typed<AppHeader, AppClaims>()
            listOf(typed.toFlattened().raw).toGeneral().typed<AppHeader, AppClaims>()
                .signatureInputs.single() shouldBe typed.signatureInput
        }
    }

    "A compact JWS signed with ES384" - {
        "parses back from its compact string" {
            val signer = es384Signer()

            // --8<-- [start:josef-jws-sign-minimal]
        /* (1)! */ val jwsSigner = JwsSigner(listOf(signer))
            val jws: JwsCompact<AppHeader, AppClaims> = jwsSigner.signCompact(
            /* (2)! */ AppHeader(algorithm = JwsAlgorithm.Signature.ES384, tenant = "acme"),
            /* (3)! */ AppClaims(subject = "alice"),
            )
        /* (4)! */ val compactString: String = jws.toString()
            // --8<-- [end:josef-jws-sign-minimal]
            JwsCompact<AppHeader, AppClaims>(compactString) shouldBe jws
        }
        "verifies with the signer's public key" {
            val signer = es384Signer()
            val jws = signedMinimal(signer)
            JwsAlgorithm.Signature.ES384.verifierFor(signer.publicKey)
                .verify(jws.signatureInput, jws.signature) shouldBe SignatureVerifier.Success
        }
        "carries the custom tenant header member" { signedMinimal(es384Signer()).header.tenant shouldBe "acme" }
        "carries the payload" { signedMinimal(es384Signer()).payload.subject shouldBe "alice" }
    }

    "A JWKS" - {
        "round-trips through JSON" {
            val keys = twoKeys()

            // --8<-- [start:josef-jwks-serialize]
            val jwks = JsonWebKeySet(keys)
            val json: String = joseCompliantSerializer.encodeToString(jwks)
            val parsed: JsonWebKeySet = joseCompliantSerializer.decodeFromString(json)
            // --8<-- [end:josef-jwks-serialize]
            parsed shouldBe jwks
        }
        "serializes to an object with a keys array" {
            joseCompliantSerializer.encodeToString(JsonWebKeySet(twoKeys())) shouldStartWith """{"keys":[{"""
        }
        "parses with its key IDs in order" {
            val json = joseCompliantSerializer.encodeToString(JsonWebKeySet(twoKeys()))
            joseCompliantSerializer.decodeFromString<JsonWebKeySet>(json).keys.map { it.keyId } shouldBe
                listOf("key-0", "key-1")
        }
        "of public keys parses without symmetric key material" {
            val json = joseCompliantSerializer.encodeToString(JsonWebKeySet(twoKeys()))
            joseCompliantSerializer.decodeFromString<JsonWebKeySet>(json).keys.all { it.k == null } shouldBe true
        }
    }

    "A received JWE" - {
        "exposes its algorithms and ciphertext" {
            // --8<-- [start:josef-jwe-parse]
        /* (1)! */ val jwe: JweEncrypted = JweEncrypted.deserialize(receivedJwe)
            val algorithm: JweAlgorithm? = jwe.header.algorithm
            val encryption: JweEncryption? = jwe.header.encryption
            val ciphertext: ByteArray = jwe.ciphertext
            // --8<-- [end:josef-jwe-parse]
            algorithm shouldBe JweAlgorithm.A128KW
            encryption shouldBe JweEncryption.A128CBC_HS256
            ciphertext.size shouldBe 32
        }
        "serializes to the received compact form" {
            JweEncrypted.deserialize(receivedJwe).shouldBeInstanceOf<JweEncrypted>().serialize() shouldBe receivedJwe
        }
    }
}
