package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.internals.sha256
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeSameInstanceAs
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString

private fun decode(json: String): JsonWebKey = joseCompliantSerializer.decodeFromString(JsonWebKey.serializer(), json)
private fun encode(jwk: JsonWebKey): String = joseCompliantSerializer.encodeToString(JsonWebKey.serializer(), jwk)

/** The P-256 public key of RFC 7517 Appendix A.1, with `use` and `kid`. */
private const val RFC7517_EC_KEY = """{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",""" +
        """"y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM","use":"enc","kid":"1"}"""

/** An AKP JWK of an algorithm no provider knows, with `kid` and `use`. */
private const val AKP_KEY = """{"kty":"AKP","alg":"X-CURSORY","pub":"AAECAw","kid":"cursory","use":"sig"}"""

/** The required members of [AKP_KEY] in the order of RFC 7638 Section 3.3 (RFC 9964 Section 6). */
private const val AKP_MINIMAL_KEY = """{"alg":"X-CURSORY","kty":"AKP","pub":"AAECAw"}"""

/** JWKs as the representation of public keys, the AKP key type and JWK thumbprints. */
val JwkPublicKeyFormatTest by matrixSuite {

    "a JWK converted to a public key" - {
        "re-encodes to the JWK it was decoded from, metadata included" {
            val jwk = decode(RFC7517_EC_KEY)
            jwk.toPublicKey().jsonWebKey shouldBeSameInstanceAs jwk
        }
        "carries its kid as jwkId" {
            decode(RFC7517_EC_KEY).toPublicKey().jwkId shouldBe "1"
        }

        @Suppress("DEPRECATION")
        "is converted by the deprecated toJsonWebKey with only its kid replaced" {
            val jwk = decode(RFC7517_EC_KEY)
            jwk.toPublicKey().toJsonWebKey("other") shouldBe jwk.copy(keyId = "other")
        }
    }

    "a public key not decoded from a JWK" - {
        // The provider itself retains nothing; only JsonWebKey.toPublicKey() does.
        fun freshKey() = IndispensableJwkFormats.decodeFromJwk(decode(RFC7517_EC_KEY))!!

        "encodes to kty and its key members only" {
            val jwk = decode(RFC7517_EC_KEY)
            freshKey().jsonWebKey shouldBe JsonWebKey(type = JwkType.EC, curve = ECCurve.SECP_256_R_1, x = jwk.x, y = jwk.y)
        }
        "encodes without its jwkId" {
            freshKey().also { it.jwkId = "mine" }.jsonWebKey.keyId shouldBe null
        }

        @Suppress("DEPRECATION")
        "gets its jwkId as kid from the deprecated toJsonWebKey" {
            freshKey().also { it.jwkId = "mine" }.toJsonWebKey().keyId shouldBe "mine"
        }
    }

    "an EC JWK without y does not convert, with the built-in provider's complaint as diagnostic" {
        val incomplete = decode(RFC7517_EC_KEY).copy(y = null)
        shouldThrow<UnsupportedCryptoException> { incomplete.toPublicKey() }.message shouldContain "y-coordinate"
    }

    "AKP JWKs" - {
        "decode with kty AKP" {
            decode(AKP_KEY).type shouldBeSameInstanceAs JwkType.AKP
        }
        "decode their pub" {
            decode(AKP_KEY).pub shouldBe byteArrayOf(0, 1, 2, 3)
        }
        "round trip through JSON" {
            decode(encode(decode(AKP_KEY))) shouldBe decode(AKP_KEY)
        }
        "reduce to alg, kty and pub, in that order (RFC 9964 Section 6)" {
            encode(decode(AKP_KEY).toMinimalJsonWebKey()) shouldBe AKP_MINIMAL_KEY
        }
        "hash their required members for the thumbprint" {
            decode(AKP_KEY).jwkThumbprint shouldBe "urn:ietf:params:oauth:jwk-thumbprint:sha-256:" +
                    AKP_MINIMAL_KEY.encodeToByteArray().sha256().encodeToString(Base64UrlStrict)
        }
        "without alg have no thumbprint" {
            shouldThrow<IllegalArgumentException> { decode(AKP_KEY).copy(algorithm = null).jwkThumbprint }
        }
        "without pub have no thumbprint" {
            shouldThrow<IllegalArgumentException> { decode(AKP_KEY).copy(pub = null).jwkThumbprint }
        }
        "do not convert to a public key without a provider for their alg" {
            shouldThrow<UnsupportedCryptoException> { decode(AKP_KEY).toPublicKey() }
        }
    }

    // Before, these hashed the whole JWK, so that keys of an unknown type with equal members collided.
    data(
        "JWKs without a set of required members have no thumbprint",
        listOf(
            "an unknown kty" to """{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}""",
            "no kty" to """{"x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}""",
        ),
        nameFn = { it.first },
    ) test { (_, json) ->
        shouldThrow<IllegalArgumentException> { decode(json).jwkThumbprint }
    }
}
