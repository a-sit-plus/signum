package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import kotlinx.serialization.SerializationException

/**
 * Compact JWS and JWE consist of base64url characters and dots only (RFC 7515 and RFC 7516, Section 7.1). Anything
 * else, and any non-canonical encoding, is rejected rather than skipped or read as standard base64, so that one JWS or
 * JWE has one compact form.
 */
val JoseCompactAlphabetTest by matrixSuite {
    /** A compact JWS whose protected header is `{"alg":"none"}`, so every part decodes. */
    val jws = "eyJhbGciOiJub25lIn0.e30.AAAA"
    /** A compact JWE whose header is `{"alg":"dir","enc":"A128GCM"}`, so every part decodes. */
    val jwe = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4R0NNIn0.AAAA.AAAA.AAAA.AAAA"

    class Stray(val name: String, val insert: (String) -> String)

    val strays = listOf(
        Stray("a space") { it.replaceFirst(".", " .") },
        Stray("a line break") { it.replaceFirst(".", "\n.") },
        Stray("standard base64 '+'") { it.replace(".AAAA", ".AA+A") },
        Stray("standard base64 '/'") { it.replace(".AAAA", ".AA/A") },
        Stray("padding '='") { it.replace(".AAAA", ".AAA=") },
        Stray("a non-ASCII letter") { it.replaceFirst(".", "ä.") },
        Stray("nonzero trailing bits") { it.replace(".AAAA", ".AAB") },
    )

    "A compact JWS with a character outside base64url fails to decode" - {
        strays.asData(nameFn = { it.name }) test { stray ->
            shouldThrow<SerializationException> { JwsCompact.Raw(stray.insert(jws)) }
        }
    }

    "A compact JWE with a character outside base64url fails to decode" - {
        strays.asData(nameFn = { it.name }) test { stray ->
            shouldThrow<SerializationException> { JweEncrypted.deserialize(stray.insert(jwe)) }
        }
    }

    class JsonCase(val name: String, val decode: () -> Any)
    "A base64url JSON member that is not canonical unpadded base64url fails to decode" - {
        val signature = "A".repeat(86)
        listOf(
            JsonCase("a flattened JWS signature with '+'") {
                joseCompliantSerializer.decodeFromString(
                    JwsRaw.serializer(),
                    """{"protected":"eyJhbGciOiJFUzI1NiJ9","payload":"e30","signature":"${signature.dropLast(1)}+"}"""
                )
            },
            JsonCase("a flattened JWS payload with padding") {
                joseCompliantSerializer.decodeFromString(
                    JwsRaw.serializer(),
                    """{"protected":"eyJhbGciOiJFUzI1NiJ9","payload":"e30=","signature":"$signature"}"""
                )
            },
            JsonCase("a JWK coordinate with '/'") {
                joseCompliantSerializer.decodeFromString<JsonWebKey>(
                    """{"kty":"oct","k":"AA/A"}"""
                )
            },
            JsonCase("a JWK coordinate with padding") {
                joseCompliantSerializer.decodeFromString<JsonWebKey>("""{"kty":"oct","k":"AAA="}""")
            },
            JsonCase("a JWK coordinate with nonzero trailing bits") {
                joseCompliantSerializer.decodeFromString<JsonWebKey>("""{"kty":"oct","k":"AAB"}""")
            },
        ).asData(nameFn = { it.name }) test { case -> shouldThrow<SerializationException> { case.decode() } }
    }

    "The unaltered compact forms decode" - {
        "JWS" { val _ = JwsCompact.Raw(jws) }
        "JWE" { val _ = JweEncrypted.deserialize(jwe) }
    }
}
