package at.asitplus.signum.indispensable.cosef.io

import at.asitplus.signum.internals.test.cborDataItem
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.property.Arb
import kotlinx.serialization.Serializable

// Inputs are built by hand around the generated item, so that its bytes go in verbatim. The comment above each is its
// diagnostic notation (RFC 8949, Section 8); 0_0 is 0 with a one-byte argument, 0x1800.

/** Joins hex segments (spaces inside a segment are ignored) into the bytes they spell. */
private fun cborHex(vararg segments: String): ByteArray = segments.joinToString("").replace(" ", "").hexToByteArray()

/** Test names: the case index and the start of the item's hex. */
private fun itemName(index: Long, item: ByteArray): String =
    "$index: " + item.toHexString().let { if (it.length > 40) it.take(40) + "…" else it }

@Serializable
private data class PropertyRawBetweenFields(
    val before: Long,
    @Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw,
    val after: String,
)

@Serializable
private data class PropertyRawList(val items: List<@Serializable(with = CborRaw.InlineSerializer::class) CborRaw>)

val StructuredCosePropertyTest by matrixSuite {
    // 256 cases each: one decode per case, so the suite runs in a few seconds.

    property(
        "generated CBOR data items are single well-formed items",
        Arb.cborDataItem(),
        iterations = 256,
        nameFn = { index, item -> itemName(index, item) },
    ) test { item ->
        CborRaw.deserialize(item).encoded shouldBe item
    }

    property(
        "a generated item as a class field between two others decodes byte-exact",
        Arb.cborDataItem(),
        iterations = 256,
        nameFn = { index, item -> itemName(index, item) },
    ) test { item ->
        // {"before": 1, "raw": <item>, "after": "x"}
        val input = cborHex("A3", "66 6265666F7265 01", "63 726177") + item + cborHex("65 6166746572 6178")
        coseCompliantSerializer.decodeFromByteArray(PropertyRawBetweenFields.serializer(), input).raw.encoded shouldBe
                item
    }

    property(
        "a generated item as a list element decodes byte-exact",
        Arb.cborDataItem(),
        iterations = 256,
        nameFn = { index, item -> itemName(index, item) },
    ) test { item ->
        // {"items": [true, <item>, 0_0]}
        val input = cborHex("A1", "65 6974656D73", "83", "F5") + item + cborHex("1800")
        coseCompliantSerializer.decodeFromByteArray(PropertyRawList.serializer(), input).items
            .map { it.encoded.toHexString() } shouldBe listOf("f5", item.toHexString(), "1800")
    }
}
