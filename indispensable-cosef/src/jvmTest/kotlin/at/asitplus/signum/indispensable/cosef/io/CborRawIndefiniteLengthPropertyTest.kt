package at.asitplus.signum.indispensable.cosef.io

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.internals.test.CborIndefiniteLengthVariant
import at.asitplus.signum.internals.test.cborIndefiniteLengthVariant
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.property.Arb
import kotlinx.serialization.Serializable

/** Joins hex segments (spaces inside a segment are ignored) into the bytes they spell. */
private fun cborHex(vararg segments: String): ByteArray = segments.joinToString("").replace(" ", "").hexToByteArray()

/** Test names: the case index and the start of the indefinite-length form's hex. */
private fun variantName(index: Long, variant: CborIndefiniteLengthVariant): String =
    "$index: " + variant.indefinite.toHexString().let { if (it.length > 40) it.take(40) + "…" else it }

/**
 * Everything the accessors return for [item], recursively, as plain values, so that two encodings of the same value
 * compare equal: type, tags, `isNull`, the integer, float, boolean, string and byte string values, the items of an
 * array, the entries of a map, and the value [CborRaw.get] finds for each integer and text key.
 */
private fun accessorValues(item: CborRaw): List<Any?> = listOf(
    item.type,
    item.tags,
    item.isNull,
    when (item.type) {
        CborRaw.Type.UNSIGNED_INT, CborRaw.Type.NEGATIVE_INT -> item.untagged.encoded.toHexString()
        CborRaw.Type.BYTE_STRING -> item.bytes().toHexString()
        CborRaw.Type.TEXT_STRING -> item.text()
        CborRaw.Type.ARRAY -> item.items().map(::accessorValues)
        CborRaw.Type.MAP -> item.entries().map { (key, value) ->
            val lookedUp = when {
                key.tags.isNotEmpty() -> null
                key.type == CborRaw.Type.TEXT_STRING -> item[key.text()]
                // integers beyond the Long range have no get(Long)
                key.type == CborRaw.Type.UNSIGNED_INT || key.type == CborRaw.Type.NEGATIVE_INT ->
                    catchingUnwrapped { key.long() }.getOrNull()?.let { item[it] }

                else -> null
            }
            listOf(accessorValues(key), accessorValues(value), lookedUp?.let(::accessorValues))
        }

        CborRaw.Type.FALSE, CborRaw.Type.TRUE -> item.bool()
        CborRaw.Type.FLOAT -> item.double().toRawBits()
        else -> item.untagged.encoded.toHexString()
    },
)

@Serializable
private data class PropertyIndefiniteBetweenFields(
    val before: Long,
    @Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw,
    val after: String,
)

val CborRawIndefiniteLengthPropertyTest by matrixSuite {
    // 256 cases each: one parse per case, so the suite runs in a few seconds.

    property(
        "an item re-encoded with random indefinite lengths parses and keeps its exact bytes",
        Arb.cborIndefiniteLengthVariant(),
        iterations = 256,
        nameFn = ::variantName,
    ) test { variant ->
        CborRaw.deserialize(variant.indefinite).encoded shouldBe variant.indefinite
    }

    property(
        "an item re-encoded with random indefinite lengths returns the same values through every accessor",
        Arb.cborIndefiniteLengthVariant(),
        iterations = 256,
        nameFn = ::variantName,
    ) test { variant ->
        accessorValues(CborRaw.deserialize(variant.indefinite)) shouldBe
                accessorValues(CborRaw.deserialize(variant.definite))
    }

    // kotlinx cannot decode a string without chunks (0x5FFF, 0x7FFF), so StructuredCose cannot either.
    property(
        "an item with random indefinite lengths as a class field decodes and re-encodes byte-exact",
        Arb.cborIndefiniteLengthVariant(chunklessStrings = false),
        iterations = 256,
        nameFn = ::variantName,
    ) test { variant ->
        // {"before": 1, "raw": <item>, "after": "x"}
        val input = cborHex("A3", "66 6265666F7265 01", "63 726177") + variant.indefinite +
                cborHex("65 6166746572 6178")
        val decoded = coseCompliantSerializer.decodeFromByteArray(PropertyIndefiniteBetweenFields.serializer(), input)
        coseCompliantSerializer.encodeToByteArray(PropertyIndefiniteBetweenFields.serializer(), decoded) shouldBe input
    }
}
