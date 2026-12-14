// Target: indispensable-josef, src/commonTest/kotlin/at/asitplus/signum/indispensable/josef/
package at.asitplus.signum.indispensable.josef

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject

/**
 * RFC 7516 Section 4.1.13 (crit, as in RFC 7515 Section 4.1.11) and Section 4.1.3 (zip) are must-understand. JweHeader
 * models neither and joseCompliantSerializer ignores unknown keys, so a received JWE's `crit` (and `zip`) vanish from
 * the typed header: a caller who decrypts with JweEncrypted.header cannot apply the check the manual asks for
 * ("every name listed in crit"). Expected: either decoding rejects a crit it cannot represent, or the header keeps it.
 */
val SweepJoseJweCritDroppedTest by matrixSuite {
    val header = """{"alg":"A128KW","enc":"A128GCM","crit":["exp_policy"],"exp_policy":1}"""
    val compact = header.encodeToByteArray().encodeToString(Base64UrlStrict) + ".AAAA.AAAA.AAAA.AAAA"

    "A JWE header with crit is rejected or keeps crit" {
        val decoded = catchingUnwrapped { JweEncrypted.deserialize(compact) }
        decoded.exceptionOrNull()?.let { it.shouldBeInstanceOf<SerializationException>() }
        decoded.getOrNull()?.let {
            // Fails today: the re-encoded typed header has no crit member.
            joseCompliantSerializer.encodeToJsonElement(JweHeader.serializer(), it.header).jsonObject["crit"] shouldBe
                JsonArray(listOf(JsonPrimitive("exp_policy")))
        }
    }
}
