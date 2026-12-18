package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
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
        val key = jwk("""{"kty":"XYZ","x":"AQID"}""")

        "decodes to an UNKNOWN type with its text" { key.type shouldBe JwkType.UNKNOWN("XYZ") }
        "is written back unchanged" { key.json() shouldContain """"kty":"XYZ"""" }
        "has no public key" { shouldThrow<UnsupportedCryptoException> { key.toPublicKey() } }
    }

    "an unknown crv" - {
        val key = jwk("""{"kty":"EC","crv":"P-999","x":"AQID","y":"AQID"}""")

        "decodes to an UNKNOWN curve with its text" { key.curve shouldBe JwkCurve.UNKNOWN("P-999") }
        "is written back unchanged" { key.json() shouldContain """"crv":"P-999"""" }
        "maps to no curve" { shouldThrow<UnsupportedCryptoException> { key.curve!!.toEcCurve() } }
        "has no public key" { shouldThrow<UnsupportedCryptoException> { key.toPublicKey() } }
    }

    "an UNKNOWN type" - {
        "equals an UNKNOWN type with the same text" { JwkType.UNKNOWN("XYZ") shouldBe JwkType.UNKNOWN("XYZ") }
        "differs from an UNKNOWN type with another text" { JwkType.UNKNOWN("XYZ") shouldNotBe JwkType.UNKNOWN("ABC") }
        // so that code matching it keeps working once the type gets a constant
        "equals the known type with the same text" {
            JwkType.UNKNOWN("EC") shouldBe JwkType.EC
            JwkType.EC shouldBe JwkType.UNKNOWN("EC")
        }
        "has the hash code of the known type with the same text" {
            JwkType.UNKNOWN("EC").hashCode() shouldBe JwkType.EC.hashCode()
        }
    }

    "an UNKNOWN curve" - {
        "equals an UNKNOWN curve with the same text" { JwkCurve.UNKNOWN("P-999") shouldBe JwkCurve.UNKNOWN("P-999") }
        "differs from an UNKNOWN curve with another text" { JwkCurve.UNKNOWN("P-999") shouldNotBe JwkCurve.UNKNOWN("X") }
        // so that code matching it keeps working once the curve gets a constant
        "equals the known curve with the same text" {
            JwkCurve.UNKNOWN("P-256") shouldBe JwkCurve.P256
            JwkCurve.P256 shouldBe JwkCurve.UNKNOWN("P-256")
        }
        "has the hash code of the known curve with the same text" {
            JwkCurve.UNKNOWN("P-256").hashCode() shouldBe JwkCurve.P256.hashCode()
        }
        "maps to the curve of the known curve with the same text" {
            JwkCurve.UNKNOWN("P-256").toEcCurve() shouldBe ECCurve.SECP_256_R_1
        }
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
        "keeps a key with an unknown kty as an UNKNOWN type" {
            val set = joseCompliantSerializer.decodeFromString(
                JsonWebKeySet.serializer(),
                """{"keys":[{"kty":"XYZ","x":"AQID"},{"kty":"oct","k":"AQID"}]}""",
            )
            set.keys shouldHaveSize 2
            set.keys.map { it.type } shouldBe listOf(JwkType.UNKNOWN("XYZ"), JwkType.SYM)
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
