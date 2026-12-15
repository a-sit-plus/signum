package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import io.kotest.assertions.throwables.shouldThrow
import kotlinx.serialization.SerializationException

/**
 * A header whose UTF-8 is invalid fails to decode. Replacing the invalid bytes with U+FFFD would let different
 * signed bytes decode to the same header.
 */
val JoseInvalidUtf8Test by matrixSuite {
    /** A valid JSON object whose `kid` string holds the byte 0xFF, which is never valid UTF-8. */
    fun header(json: String) = (json.substringBefore("#").encodeToByteArray() + byteArrayOf(0xFF.toByte()) +
            json.substringAfter("#").encodeToByteArray()).encodeToString(Base64UrlStrict)

    "A JWS protected header with invalid UTF-8 fails to decode" {
        val protected = header("""{"alg":"ES256","kid":"#"}""")
        shouldThrow<SerializationException> {
            joseCompliantSerializer.decodeFromString(
                JwsRaw.serializer(), """{"protected":"$protected","payload":"e30","signature":"${"A".repeat(86)}"}"""
            )
        }
    }

    "A JWE header with invalid UTF-8 fails to decode" {
        val protected = header("""{"alg":"dir","enc":"A128GCM","kid":"#"}""")
        shouldThrow<SerializationException> { JweEncrypted.deserialize("$protected.AAAA.AAAA.AAAA.AAAA") }
    }
}
