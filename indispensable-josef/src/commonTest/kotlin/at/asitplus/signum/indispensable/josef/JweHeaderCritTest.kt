package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.io.Base64UrlStrict
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.SerializationException

private fun compactJwe(header: String) =
    header.encodeToByteArray().encodeToString(Base64UrlStrict) + ".AAAA.AAAA.AAAA.AAAA"

/**
 * RFC 7516 Section 4.1.13 (`crit`, with the rules of RFC 7515 Section 4.1.11) and Section 4.1.3 (`zip`) are
 * must-understand parameters, so a received JWE keeps both in its header for the recipient to check.
 */
val JweHeaderCritTest by matrixSuite {

    "A JWE header keeps crit" {
        JweEncrypted.deserialize(
            compactJwe("""{"alg":"A128KW","enc":"A128GCM","crit":["exp_policy"],"exp_policy":1}""")
        ).header.crit shouldBe listOf("exp_policy")
    }

    "A JWE header keeps zip" {
        JweEncrypted.deserialize(compactJwe("""{"alg":"A128KW","enc":"A128GCM","zip":"DEF"}"""))
            .header.compression shouldBe "DEF"
    }

    listOf(
        "names an absent parameter" to """{"alg":"A128KW","enc":"A128GCM","crit":["exp_policy"]}""",
        "is empty" to """{"alg":"A128KW","enc":"A128GCM","crit":[]}""",
        "names a parameter twice" to """{"alg":"A128KW","enc":"A128GCM","crit":["x","x"],"x":1}""",
        "is not an array of names" to """{"alg":"A128KW","enc":"A128GCM","crit":[1]}""",
    ).asData(nameFn = { "A JWE whose crit ${it.first} is rejected" }) test { (_, header) ->
        shouldThrow<SerializationException> { JweEncrypted.deserialize(compactJwe(header)) }
    }
}
