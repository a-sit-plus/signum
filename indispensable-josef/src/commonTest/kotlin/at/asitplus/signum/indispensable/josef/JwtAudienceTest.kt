package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.*
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.property.Arb
import io.kotest.property.arbitrary.list
import io.kotest.property.arbitrary.string
import kotlinx.serialization.SerializationException

private fun decodeAud(value: String) =
    joseCompliantSerializer.decodeFromString<NumericDatePayload>("""{"aud":$value}""").audience

private fun encodeAud(audience: List<String>) =
    joseCompliantSerializer.encodeToString(NumericDatePayload(audience = audience))

val JwtAudienceTest by matrixSuite {
    "both RFC 7519 forms of aud decode to a list" - {
        data(sequenceOf(
            "\"https://rp.example\"" to listOf("https://rp.example"),
            "[\"https://rp.example\"]" to listOf("https://rp.example"),
            "[\"https://rp.example\",\"https://wallet.example\"]" to listOf("https://rp.example", "https://wallet.example"),
            "[]" to emptyList(),
        ), nameFn = { it.first }) test { (json, expected) ->
            decodeAud(json) shouldBe expected
        }
    }

    "null aud decodes to null" {
        decodeAud("null") shouldBe null
    }

    "aud values other than strings are rejected" - {
        data(
            sequenceOf("42", "true", "{}", "[42]", "[\"https://rp.example\",null]", "[[\"https://rp.example\"]]"),
            nameFn = { it },
        ) test { json ->
            shouldThrow<SerializationException> { decodeAud(json) }
        }
    }

    "a single audience encodes as a string" {
        encodeAud(listOf("https://rp.example")) shouldBe """{"aud":"https://rp.example"}"""
    }

    "several audiences encode as an array" {
        encodeAud(listOf("https://rp.example", "https://wallet.example")) shouldBe
            """{"aud":["https://rp.example","https://wallet.example"]}"""
    }

    "an empty audience list encodes as an empty array" {
        encodeAud(emptyList()) shouldBe """{"aud":[]}"""
    }

    property("audience lists survive a round trip", Arb.list(Arb.string(0..24), 0..4), iterations = 256,
        nameFn = { index, audience -> "$index: ${audience.size} audiences" }) test { audience ->
        joseCompliantSerializer.decodeFromString<NumericDatePayload>(encodeAud(audience)).audience shouldBe audience
    }
}
