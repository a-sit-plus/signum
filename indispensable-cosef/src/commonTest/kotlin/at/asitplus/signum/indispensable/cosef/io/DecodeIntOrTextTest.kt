@file:OptIn(SignumInternals::class)

package at.asitplus.signum.indispensable.cosef.io

import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.cosef.CoseIdentifier
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.property.Arb
import io.kotest.property.arbitrary.int
import io.kotest.property.arbitrary.string
import kotlinx.serialization.SerializationException

// decodeIntOrText, through CoseIdentifier (label = int / tstr, RFC 9052 Section 3). The comment on each case is its
// diagnostic notation (RFC 8949, Section 8); 1_0 is 1 with a one-byte argument, 0x1801.

private class IntOrTextCase(val name: String, val hex: String, val expected: CoseIdentifier)

private val intOrTextAccepted = listOf(
    IntOrTextCase("1", "01", CoseIdentifier.Numeric(1)),
    IntOrTextCase("-1", "20", CoseIdentifier.Numeric(-1)),
    IntOrTextCase("1_0, a non-preferred encoding", "1801", CoseIdentifier.Numeric(1)),
    IntOrTextCase("Int.MAX_VALUE", "1A7FFFFFFF", CoseIdentifier.Numeric(Int.MAX_VALUE)),
    IntOrTextCase("Int.MIN_VALUE", "3A7FFFFFFF", CoseIdentifier.Numeric(Int.MIN_VALUE)),
    IntOrTextCase("\"x\"", "6178", CoseIdentifier.Text("x")),
    IntOrTextCase("\"\"", "60", CoseIdentifier.Text("")),
)

private val intOrTextRejected = listOf(
    "Int.MAX_VALUE + 1" to "1A80000000",
    "Int.MIN_VALUE - 1" to "3A80000000",
    // kotlinx alone reads both as a Long that wraps: to -1 and to 0
    "ULong.MAX_VALUE, beyond the Long range" to "1BFFFFFFFFFFFFFFFF",
    "-ULong.MAX_VALUE - 1, beyond the Long range" to "3BFFFFFFFFFFFFFFFF",
    "a byte string, h'78'" to "4178",
    "an array, []" to "80",
    "a map, {}" to "A0",
    "true" to "F5",
    "null" to "F6",
    "a float, 1.0" to "F93C00",
)

private fun decodeIntOrTextLabel(hex: String): CoseIdentifier =
    coseCompliantSerializer.decodeFromByteArray(CoseIdentifier.serializer(), hex.hexToByteArray())

val DecodeIntOrTextTest by matrixSuite {
    data("an int / tstr item that coseCompliantSerializer accepts", intOrTextAccepted, nameFn = { "${it.name} (${it.hex})" }) - { case ->
        "decodes to the integer or the text it holds" {
            decodeIntOrTextLabel(case.hex) shouldBe case.expected
        }

        "decodes the same through a plain Cbor" {
            structuredCose.cbor.decodeFromByteArray(CoseIdentifier.serializer(), case.hex.hexToByteArray()) shouldBe
                case.expected
        }
    }

    data(
        "an item that is no integer in the Int range and no text string",
        intOrTextRejected,
        nameFn = { (name, hex) -> "$name ($hex)" },
    ) test { (_, hex) ->
        shouldThrow<SerializationException> { decodeIntOrTextLabel(hex) }
    }

    property("any integer label survives a round trip", Arb.int(), iterations = 256) test { value ->
        val label = CoseIdentifier.Numeric(value)
        decodeIntOrTextLabel(coseCompliantSerializer.encodeToByteArray(CoseIdentifier.serializer(), label).toHexString()) shouldBe
            label
    }

    property("any text label survives a round trip", Arb.string(), iterations = 256) test { value ->
        val label = CoseIdentifier.Text(value)
        decodeIntOrTextLabel(coseCompliantSerializer.encodeToByteArray(CoseIdentifier.serializer(), label).toHexString()) shouldBe
            label
    }
}
