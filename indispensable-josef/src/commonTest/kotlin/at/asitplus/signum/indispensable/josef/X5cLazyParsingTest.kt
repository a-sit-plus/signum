package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.pki.CertificateChain
import kotlinx.serialization.SerializationException
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe

/** `x5c` keeps the certificates as bytes, so a malformed certificate fails when the chain is parsed, not at decode. */
val X5cLazyParsingTest by matrixSuite {
    // SEQUENCE { INTEGER 1 }: DER, but no certificate
    val json = """{"kty":"oct","k":"AAAA","x5c":["MAMCAQE="]}"""

    "A JWK with a malformed x5c certificate" - {
        val key = joseCompliantSerializer.decodeFromString(JsonWebKey.serializer(), json)
        "decodes" {
            key.certificateChain shouldNotBe null
        }
        "keeps the certificate bytes" {
            key.certificateChain!!.single().toList() shouldBe listOf<Byte>(0x30, 0x03, 0x02, 0x01, 0x01)
        }
        "fails when the chain is parsed" {
            shouldThrow<SerializationException> { CertificateChain(key.certificateChain!!) }
        }
        "re-encodes to the same x5c" {
            joseCompliantSerializer.decodeFromString(
                JsonWebKey.serializer(), joseCompliantSerializer.encodeToString(JsonWebKey.serializer(), key)
            ) shouldBe key
        }
    }
}
