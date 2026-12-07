package at.asitplus.signum.indispensable.cosef.io

import at.asitplus.signum.internals.test.cborDataItem
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.property.Arb
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable

// Inputs are built by hand around the generated item, so that its bytes go in verbatim. The comment above each is its
// diagnostic notation (RFC 8949, Section 8); 0_0 is 0 with a one-byte argument, 0x1800. Every other part of an input
// is written exactly as kotlinx encodes it, so a byte-exact round trip compares the whole output, not only the item.

/** Joins hex segments (spaces inside a segment are ignored) into the bytes they spell. */
private fun cborHex(vararg segments: String): ByteArray = segments.joinToString("").replace(" ", "").hexToByteArray()

/** Test names: the case index and the start of the item's hex. */
private fun itemName(index: Long, item: ByteArray): String =
    "$index: " + item.toHexString().let { if (it.length > 40) it.take(40) + "…" else it }

/** Decodes [input] with [coseCompliantSerializer] and encodes the result again. */
private fun <T> reencode(serializer: KSerializer<T>, input: ByteArray): ByteArray =
    coseCompliantSerializer.encodeToByteArray(serializer, coseCompliantSerializer.decodeFromByteArray(serializer, input))

/** `{"before": 1, "raw": <item>, "after": "x"}` */
private fun betweenFields(item: ByteArray): ByteArray =
    cborHex("A3", "66 6265666F7265 01", "63 726177") + item + cborHex("65 6166746572 6178")

/** `{"items": [true, <item>, 0_0]}` */
private fun inList(item: ByteArray): ByteArray = cborHex("A1", "65 6974656D73", "83", "F5") + item + cborHex("1800")

@Serializable
private data class EncodingPropertyRawBetweenFields(
    val before: Long,
    @Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw,
    val after: String,
)

@Serializable
private data class EncodingPropertyRawList(
    val items: List<@Serializable(with = CborRaw.InlineSerializer::class) CborRaw>,
)

val StructuredCoseEncodingPropertyTest by matrixSuite {
    // 256 cases each: one decode and one or two encodes per case, so the suite runs in a few seconds.

    property(
        "a generated item as a class field between two others round-trips byte-exact",
        Arb.cborDataItem(),
        iterations = 256,
        nameFn = { index, item -> itemName(index, item) },
    ) test { item ->
        val input = betweenFields(item)
        reencode(EncodingPropertyRawBetweenFields.serializer(), input).toHexString() shouldBe input.toHexString()
    }

    property(
        "a generated item as a list element round-trips byte-exact",
        Arb.cborDataItem(),
        iterations = 256,
        nameFn = { index, item -> itemName(index, item) },
    ) test { item ->
        val input = inList(item)
        reencode(EncodingPropertyRawList.serializer(), input).toHexString() shouldBe input.toHexString()
    }

    property(
        "encoding the same decoded value twice gives identical bytes",
        Arb.cborDataItem(),
        iterations = 256,
        nameFn = { index, item -> itemName(index, item) },
    ) test { item ->
        val serializer = EncodingPropertyRawBetweenFields.serializer()
        val decoded = coseCompliantSerializer.decodeFromByteArray(serializer, betweenFields(item))
        coseCompliantSerializer.encodeToByteArray(serializer, decoded).toHexString() shouldBe
                coseCompliantSerializer.encodeToByteArray(serializer, decoded).toHexString()
    }
}
