package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlin.io.encoding.Base64

private fun okpJwk(json: String) = joseCompliantSerializer.decodeFromString(JsonWebKey.serializer(), json)
private fun JsonWebKey.json() = joseCompliantSerializer.encodeToString(JsonWebKey.serializer(), this)

/** The Ed25519 public key of RFC 8037 Appendix A.2. */
private const val RFC8037_X = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
private const val RFC8037_JWK = """{"crv":"Ed25519","kty":"OKP","x":"$RFC8037_X"}"""

/**
 * OKP keys (RFC 8037 Section 2): _Indispensable Josef_ knows their wire format and their thumbprint members, but
 * converts them only through registered providers.
 */
val JwkOkpKeyTest by matrixSuite {

    "the OKP key of RFC 8037 Appendix A.2" - {
        val key = okpJwk(RFC8037_JWK)

        "decodes to the OKP key type" { key.type shouldBeSameInstanceAs JwkType.OKP }
        "keeps its curve as an UNKNOWN curve" { key.curve shouldBe JwkCurve.UNKNOWN("Ed25519") }
        "keeps its public key in x" { key.x shouldBe Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT).decode(RFC8037_X) }
        "is written back unchanged" { key.json() shouldBe RFC8037_JWK }
        "has the thumbprint of RFC 8037 Appendix A.3" {
            key.jwkThumbprint shouldBe "urn:ietf:params:oauth:jwk-thumbprint:sha-256:kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
        }
        "has no public key without a provider" { shouldThrow<UnsupportedCryptoException> { key.toPublicKey() } }
    }

    "an OKP key with kid, use and alg" - {
        val key = okpJwk("""{"alg":"Ed25519","crv":"Ed25519","kid":"k1","kty":"OKP","use":"sig","x":"$RFC8037_X"}""")

        "reduces to crv, kty and x for its thumbprint" { key.toMinimalJsonWebKey().json() shouldBe RFC8037_JWK }
        "has the thumbprint of the bare key" { key.jwkThumbprint shouldBe okpJwk(RFC8037_JWK).jwkThumbprint }
    }

    data(
        "OKP keys without a required member have no thumbprint",
        listOf(
            "without crv" to """{"kty":"OKP","x":"$RFC8037_X"}""",
            "without x" to """{"crv":"Ed25519","kty":"OKP"}""",
        ),
        nameFn = { it.first },
    ) test { (_, json) ->
        shouldThrow<IllegalArgumentException> { okpJwk(json).jwkThumbprint }
    }
}
