package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import kotlinx.serialization.SerializationException

/** Every JWS and JWE decoding failure is a SerializationException, as the manual's "Failures" section promises. */
val JoseDecodingFailureTypeTest by matrixSuite {
    class Case(val name: String, val decode: () -> Any)

    listOf(
        Case("a flattened JWS with an empty protected header, through JwsRaw") {
            joseCompliantSerializer.decodeFromString(
                JwsRaw.serializer(), """{"protected":"e30","payload":"e30","signature":"AAAA"}"""
            )
        },
        Case("a flattened JWS with an empty protected header, through JwsFlattened.Raw") {
            joseCompliantSerializer.decodeFromString(
                JwsFlattened.Raw.serializer(), """{"protected":"e30","payload":"e30","signature":"AAAA"}"""
            )
        },
        Case("a general JWS whose signature element has an empty protected header") {
            joseCompliantSerializer.decodeFromString(
                JwsGeneral.Raw.serializer(),
                """{"payload":"e30","signatures":[{"protected":"e30","signature":"AAAA"}]}"""
            )
        },
        Case("a JWE with three parts, through JweEncryptedSerializer") {
            joseCompliantSerializer.decodeFromString(JweEncryptedSerializer, "\"e30.AAAA.AAAA\"")
        },
        Case("a JWE whose segment is not base64url, through JweEncryptedSerializer") {
            joseCompliantSerializer.decodeFromString(JweEncryptedSerializer, "\"A.A.A.A.A\"")
        },
        Case("a JWE with three parts, through JweEncrypted.deserialize") {
            JweEncrypted.deserialize("e30.AAAA.AAAA")
        },
    ).asData(nameFn = { "Decoding ${it.name} fails with SerializationException" }) test { case ->
        // Fails today: IllegalArgumentException (or EncodingException) is thrown instead.
        shouldThrow<SerializationException> { case.decode() }
    }
}
