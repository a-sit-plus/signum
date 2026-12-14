package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import kotlinx.serialization.SerializationException

/** Every failure while decoding a received JOSE structure is a [SerializationException]. */
val JoseDecodingFailureTest by matrixSuite {

    "Typed JWS decoding" - {
        val payload = """{ "sub": "alice" }""".encodeToByteArray()
        data class Case(val name: String, val protectedHeader: String)
        listOf(
            Case("an empty crit list", """{ "alg": "RS256", "crit": [] }"""),
            Case("crit naming an absent member", """{ "alg": "RS256", "crit": ["exp"] }"""),
            Case("a header that is not JSON", """not json"""),
        ).asData(nameFn = { it.name }) test { case ->
            val raw = JwsCompact.Raw(case.protectedHeader.encodeToByteArray(), payload, byteArrayOf(1, 2, 3))
            shouldThrow<SerializationException> { raw.typed<SigningHeader, SigningPayload>() }
        }
    }

    "A general JWS without signatures fails with SerializationException" {
        shouldThrow<SerializationException> {
            joseCompliantSerializer.decodeFromString(JwsGeneral.Raw.serializer(), """{ "payload": "e30", "signatures": [] }""")
        }
    }

    "A JWK whose k is not base64url fails with SerializationException" {
        shouldThrow<SerializationException> {
            joseCompliantSerializer.decodeFromString(JsonWebKey.serializer(), """{ "kty": "oct", "k": "!!!" }""")
        }
    }
}
