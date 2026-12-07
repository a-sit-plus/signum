package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.cosef.io.structuredCose
import at.asitplus.testballoon.matrix.*
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.property.Arb
import io.kotest.property.arbitrary.list
import io.kotest.property.arbitrary.string
import kotlinx.serialization.BinaryFormat
import kotlinx.serialization.SerializationException

private class Format(val name: String, val format: BinaryFormat) {
    fun decodeAud(audHex: String) = format.decodeFromByteArray(TestCwtClaims.serializer(), "a103$audHex".hexToByteArray()).audience
    fun encodeAud(audience: List<String>) = format.encodeToByteArray(TestCwtClaims.serializer(), TestCwtClaims(audience = audience)).toHexString()
}

// coseCompliantSerializer looks at the item; a plain Cbor cannot, so CwtAudienceSerializer tries an array first there.
private val formats = listOf(
    Format("coseCompliantSerializer", coseCompliantSerializer),
    Format("plain Cbor", @OptIn(SignumInternals::class) structuredCose.cbor),
)

val CwtAudienceTest by matrixSuite {
    data("under", formats, nameFn = { it.name }) - { format ->
        "both RFC 8392 forms of aud decode to a list" - {
            data(sequenceOf(
                "6161" to listOf("a"),
                "816161" to listOf("a"),
                "8261616162" to listOf("a", "b"),
                "80" to emptyList(),
            ), nameFn = { it.first }) test { (audHex, expected) ->
                format.decodeAud(audHex) shouldBe expected
            }
        }

        "null aud decodes to null" {
            format.decodeAud("f6") shouldBe null
        }

        "aud values other than text strings are rejected" - {
            // 1, h'61', {1: 1}, [1], ["a", 1]. Not {}: kotlinx reads an empty map as null for any nullable property.
            data(sequenceOf("01", "4161", "a10101", "8101", "82616101"), nameFn = { it }) test { audHex ->
                shouldThrow<SerializationException> { format.decodeAud(audHex) }
            }
        }

        "a single audience encodes as a text string" {
            format.encodeAud(listOf("a")) shouldBe "a1036161"
        }

        "several audiences encode as an array" {
            format.encodeAud(listOf("a", "b")) shouldBe "a1038261616162"
        }

        "an empty audience list encodes as an empty array" {
            format.encodeAud(emptyList()) shouldBe "a10380"
        }

        property("audience lists survive a round trip", Arb.list(Arb.string(0..24), 0..4), iterations = 256,
            nameFn = { index, audience -> "$index: ${audience.size} audiences" }) test { audience ->
            format.format.decodeFromByteArray(TestCwtClaims.serializer(), format.encodeAud(audience).hexToByteArray())
                .audience shouldBe audience
        }
    }
}
