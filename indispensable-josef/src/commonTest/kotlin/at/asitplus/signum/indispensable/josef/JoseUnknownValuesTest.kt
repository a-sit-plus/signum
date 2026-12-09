package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain
import kotlinx.serialization.SerializationException

private fun jwk(json: String) = joseCompliantSerializer.decodeFromString(JsonWebKey.serializer(), json)
private fun JsonWebKey.json() = joseCompliantSerializer.encodeToString(JsonWebKey.serializer(), this)

/**
 * Pins how _Indispensable Josef_ treats values it does not know, as documented under "Unknown Values" in the manual
 * (`indispensable-josef.md`). Several of these are known limitations: a test that starts failing here means the
 * behaviour changed, and the manual must change with it.
 */
val JoseUnknownValuesTest by matrixSuite {

    "an unknown kty" - {
        val key = jwk("""{"kty":"OKP","crv":"Ed25519","x":"AQID"}""")

        "decodes to a null type" { key.type shouldBe null }
        "is not written back" { key.json() shouldNotContain "kty" }
    }

    "an unknown crv is not written back" {
        jwk("""{"kty":"EC","crv":"P-999","x":"AQID","y":"AQID"}""").json() shouldNotContain "crv"
    }

    "an unknown JWK member is dropped" {
        jwk("""{"kty":"RSA","n":"AQID","e":"AQAB","ext":true}""").json() shouldNotContain "ext"
    }

    "an unknown JWK alg keeps its identifier" {
        jwk("""{"kty":"EC","alg":"ES256K"}""").algorithm shouldBe JsonWebAlgorithm.UNKNOWN("ES256K")
    }

    "duplicate key_ops merge silently" {
        jwk("""{"kty":"oct","k":"AQID","key_ops":["sign","sign"]}""").keyOperations shouldBe setOf("sign")
    }

    "an unknown JWE enc decodes to null" {
        joseCompliantSerializer.decodeFromString(JweHeader.serializer(), """{"alg":"A128KW","enc":"A128XYZ"}""")
            .encryption shouldBe null
    }

    "a key set" - {
        "keeps a key with an unknown kty, with a null type" {
            val set = joseCompliantSerializer.decodeFromString(
                JsonWebKeySet.serializer(),
                """{"keys":[{"kty":"OKP","crv":"Ed25519","x":"AQID"},{"kty":"oct","k":"AQID"}]}""",
            )
            set.keys shouldHaveSize 2
            set.keys.map { it.type } shouldBe listOf(null, JwkType.SYM)
        }

        "fails as a whole on one malformed key" {
            shouldThrow<SerializationException> {
                joseCompliantSerializer.decodeFromString(
                    JsonWebKeySet.serializer(),
                    """{"keys":[{"kty":"EC","x":42},{"kty":"oct","k":"AQID"}]}""",
                )
            }
        }
    }
}
