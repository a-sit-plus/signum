@file:OptIn(ExperimentalSerializationApi::class, SignumInternals::class)

package at.asitplus.signum.indispensable.cosef.io

import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.TestCoseHeader
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import kotlinx.serialization.DeserializationStrategy
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.cbor.CborArray
import kotlinx.serialization.cbor.CborDecoder
import kotlinx.serialization.cbor.CborEncoder
import kotlinx.serialization.cbor.CborLabel
import kotlinx.serialization.cbor.KeyTags
import kotlinx.serialization.cbor.ValueTags
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlin.jvm.JvmInline

// Inputs are built by hand. The comment above each is its diagnostic notation (RFC 8949, Section 8). A suffix _0, _1,
// _2 or _3 marks an argument written with 1, 2, 4 or 8 bytes although a shorter form exists (RFC 8949, Appendix G.2),
// e.g. 0_0 is 0x1800 and 24_1 is 0x190018.

/** Joins hex segments (spaces inside a segment are ignored) into the bytes they spell. */
private fun cborHex(vararg segments: String): ByteArray = segments.joinToString("").replace(" ", "").hexToByteArray()

/** The exact bytes of a [CborRaw] as lowercase hex, so that a failure shows the encoding and not only the value. */
private val CborRaw.hex: String get() = encoded.toHexString()

private fun <T> decode(deserializer: DeserializationStrategy<T>, input: ByteArray): T =
    coseCompliantSerializer.decodeFromByteArray(deserializer, input)

/** A class with a [CborRaw] field between two other fields. */
private interface RawCarrier {
    val before: Long
    val raw: CborRaw
    val after: String
}

@Serializable
private data class RawBetweenFields(
    override val before: Long,
    @Serializable(with = CborRaw.InlineSerializer::class) override val raw: CborRaw,
    override val after: String,
) : RawCarrier

@Serializable
private data class LabeledRawBetweenFields(
    @CborLabel(1) @SerialName("before") override val before: Long,
    @CborLabel(2) @SerialName("raw") @Serializable(with = CborRaw.InlineSerializer::class) override val raw: CborRaw,
    @CborLabel(3) @SerialName("after") override val after: String,
) : RawCarrier

/** `{"before": 1, "raw": <rawHex>, "after": "x"}` */
private fun betweenFields(rawHex: String) = cborHex("A3", "66 6265666F7265 01", "63 726177", rawHex, "65 6166746572 6178")

@Serializable
private data class SignedRawHolder(val label: String, val sign: CoseSign1.Raw)

@Serializable
private data class SignedTypedHolder(val label: String, val sign: CoseSign1<TestCoseHeader, ByteArray>)

@Serializable
private data class RawInList(val items: List<@Serializable(with = CborRaw.InlineSerializer::class) CborRaw>)

@Serializable
private data class RawMapValues(val entries: Map<Long, @Serializable(with = CborRaw.InlineSerializer::class) CborRaw>)

@Serializable
private data class RawMapKeys(val keys: Map<@Serializable(with = CborRaw.InlineSerializer::class) CborRaw, Long>)

@Serializable
@CborArray
private data class RawArrayClass(
    val first: Long,
    @Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw,
    val last: String,
)

@Serializable
private data class RawArrayHolder(val array: RawArrayClass)

@Serializable
private data class NullableRaw(
    val before: Long,
    @Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw? = null,
    val after: String,
)

@JvmInline
@Serializable
private value class RawValue(@Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw)

@Serializable
private data class RawValueHolder(val before: Long, val value: RawValue, val after: String)

@Serializable
private sealed interface RawShape

@Serializable
@SerialName("raw")
private data class RawShapeRaw(@Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw) : RawShape

@Serializable
@SerialName("text")
private data class RawShapeText(val text: String) : RawShape

@Serializable
private data class RawShapeHolder(val shape: RawShape)

@Serializable
private data class SeveralRaws(
    @Serializable(with = CborRaw.InlineSerializer::class) val first: CborRaw,
    val middle: Long,
    @Serializable(with = CborRaw.InlineSerializer::class) val second: CborRaw,
    @Serializable(with = CborRaw.InlineSerializer::class) val third: CborRaw,
)

@Serializable
private data class DeepLeaf(val name: String, @Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw)

@Serializable
private data class DeepMiddle(val leaves: List<DeepLeaf>)

@Serializable
private data class DeepOuter(val id: Long, val middle: DeepMiddle)

/** Like vck's `CborOnlyIdentifierListSerializer`: refuses to work with anything but a CBOR decoder or encoder. */
private object CborOnlyStringListSerializer : KSerializer<List<String>> {
    private val delegate = ListSerializer(String.serializer())
    override val descriptor: SerialDescriptor = SerialDescriptor("CborOnlyStringList", delegate.descriptor)

    override fun serialize(encoder: Encoder, value: List<String>) {
        if (encoder !is CborEncoder) throw SerializationException("CBOR only, but got $encoder")
        delegate.serialize(encoder, value)
    }

    override fun deserialize(decoder: Decoder): List<String> {
        if (decoder !is CborDecoder) throw SerializationException("CBOR only, but got $decoder")
        return delegate.deserialize(decoder)
    }
}

@Serializable
private data class CborOnlyInner(
    @Serializable(with = CborOnlyStringListSerializer::class) val ids: List<String>,
    @Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw,
)

@Serializable
private data class CborOnlyOuter(val inner: CborOnlyInner)

@Serializable
private data class WrappedRaw(val before: Long, @Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw)

@Serializable
private data class WrappedRawHolder(val wrapped: ByteStringWrapper<WrappedRaw>)

// Classes without CborRaw fields, for comparing StructuredCose with the plain Cbor underneath it.

@Serializable
private data class PlainFields(val number: Long, val text: String, val flag: Boolean, val real: Double)

@Serializable
private data class PlainLabeled(@CborLabel(1) val number: Long, @CborLabel(2) val text: String)

@Serializable
private data class PlainContainers(
    val list: List<PlainFields>,
    val map: Map<String, Long>,
    val longKeys: Map<Long, String>,
)

@Serializable
private data class PlainNullables(val present: String? = null, val absent: Long? = null, val nested: PlainLabeled? = null)

@Serializable
@CborArray
private data class PlainArray(val first: Long, val second: String, val third: List<Long>)

@Serializable
private data class PlainTagged(@ValueTags(1u) val number: Long, @KeyTags(2u) val text: String)

@Serializable
private sealed class PlainSealed {
    @Serializable
    @SerialName("a")
    data class A(val a: Long) : PlainSealed()

    @Serializable
    @SerialName("b")
    data class B(val b: String) : PlainSealed()
}

@Serializable
private data class PlainPolymorphic(val items: List<PlainSealed>)

/** One input for a class without [CborRaw] fields, decoded with both formats. */
private class PlainShape<T>(val name: String, val deserializer: DeserializationStrategy<T>, val input: ByteArray) {
    fun decodedByStructuredCose(): T = coseCompliantSerializer.decodeFromByteArray(deserializer, input)
    fun decodedByCbor(): T = structuredCose.cbor.decodeFromByteArray(deserializer, input)
}

private fun <T> plainShape(name: String, serializer: KSerializer<T>, value: T) =
    PlainShape(name, serializer, structuredCose.cbor.encodeToByteArray(serializer, value))

private class Case(val name: String, val hex: String)

private class KeyCase(val name: String, val deserializer: DeserializationStrategy<RawCarrier>, val input: ByteArray)

val StructuredCoseDecodingTest by matrixSuite {

    "a COSE_Sign1 embedded in another class" - {
        // The vector of CoseStructureSerializationTest, embedded:
        // {"label": "x", "sign": [h'A10126', {-65537: 1(1), "p": 24_1}, h'', h'0102']}
        val input = cborHex(
            "A2", "65 6C6162656C", "61 78", "64 7369676E",
            "84", "43 A10126", "A2 3A00010000 C101 6170 190018", "40", "42 0102",
        )
        // {-65537: 1(1), "p": 24_1}
        val unprotected = "a23a00010000c1016170190018"

        "keeps its unprotected header byte-exact as COSE_Sign1.Raw" {
            decode(SignedRawHolder.serializer(), input).sign.unprotectedHeader.hex shouldBe unprotected
        }

        "keeps the tag of an unprotected parameter" {
            decode(SignedRawHolder.serializer(), input).sign.unprotectedHeader[-65537L].shouldNotBeNull().tags shouldBe
                    listOf(1uL)
        }

        "keeps its unprotected header byte-exact as a typed CoseSign1" {
            decode(SignedTypedHolder.serializer(), input).sign.raw.unprotectedHeader.hex shouldBe unprotected
        }
    }

    data(
        "an embedded CborRaw keeps the exact bytes of",
        listOf(
            Case("0_0", "1800"),
            Case("1_1", "190001"),
            Case("1_2", "1a00000001"),
            Case("1_3", "1b0000000000000001"),
            Case("-1_0", "3800"),
            Case("a byte string with a one-byte length, h'FF'", "5801ff"),
            Case("a text string with a two-byte length, \"a\"", "79000161"),
            Case("an array with a one-byte count, [1]", "980101"),
            Case("a map with a one-byte count, {1: 2}", "b8010102"),
            Case("a tag with a one-byte number, 1(1)", "d80101"),
            Case("a tag with a four-byte number, 65536(1)", "da0001000001"),
            Case("nested tags, 1(24(0_0))", "c1d8181800"),
            Case("a tagged map with non-preferred entries, 1({1_0: 2_1})", "c1a11801190002"),
            Case("1.0 as a single-precision float", "fa3f800000"),
            Case("1.0 as a double-precision float", "fb3ff0000000000000"),
            Case("an indefinite-length array, [_ 1, 0_0]", "9f011800ff"),
            Case("an empty indefinite-length array, [_ ]", "9fff"),
            Case("an indefinite-length map, {_ 1: [_ ]}", "bf019fffff"),
            Case("a chunked byte string, (_ h'01', h'')", "5f410140ff"),
            Case("a chunked text string, (_ \"a\", \"b\")", "7f61616162ff"),
            Case("a tagged indefinite-length map, 1({_ \"x\": (_ h'00')})", "c1bf61785f4100ffff"),
            Case("a definite-length array holding indefinite-length items, [[_ ], {_ }]", "829fffbfff"),
        ),
        nameFn = { "${it.name} (${it.hex})" },
    ) test { case ->
        decode(RawBetweenFields.serializer(), betweenFields(case.hex)).raw.hex shouldBe case.hex
    }

    // 1(1_1), tagged and non-preferred, so that any rebuilt or misplaced slice shows
    val tagged = "c1190001"

    data(
        "class map keys around a CborRaw field",
        listOf(
            KeyCase(
                "an unknown name key before it",
                RawBetweenFields.serializer(),
                // {"before": 1, "zzz": 1(2), "raw": 1(1_1), "after": "x"}
                cborHex("A4", "66 6265666F7265 01", "63 7A7A7A C102", "63 726177 C1190001", "65 6166746572 6178"),
            ),
            KeyCase(
                "an unknown name key after it",
                RawBetweenFields.serializer(),
                // {"before": 1, "raw": 1(1_1), "zzz": {1: 2}, "after": "x"}
                cborHex("A4", "66 6265666F7265 01", "63 726177 C1190001", "63 7A7A7A A10102", "65 6166746572 6178"),
            ),
            KeyCase(
                "unknown name and integer keys on both sides",
                RawBetweenFields.serializer(),
                // {"zzz": h'00', "before": 1, 99: "q", "raw": 1(1_1), "yyy": 1(2), "after": "x", 100: null}
                cborHex(
                    "A7", "63 7A7A7A 4100", "66 6265666F7265 01", "1863 6171", "63 726177 C1190001",
                    "63 797979 C102", "65 6166746572 6178", "1864 F6",
                ),
            ),
            KeyCase(
                "name keys in reverse order",
                RawBetweenFields.serializer(),
                // {"after": "x", "raw": 1(1_1), "before": 1}
                cborHex("A3", "65 6166746572 6178", "63 726177 C1190001", "66 6265666F7265 01"),
            ),
            KeyCase(
                "label keys",
                LabeledRawBetweenFields.serializer(),
                // {1: 1, 2: 1(1_1), 3: "x"}
                cborHex("A3", "01 01", "02 C1190001", "03 6178"),
            ),
            KeyCase(
                "label keys with unknown labels on both sides",
                LabeledRawBetweenFields.serializer(),
                // {1: 1, 7: 1(2), 2: 1(1_1), -1: [1], 3: "x"}
                cborHex("A5", "01 01", "07 C102", "02 C1190001", "20 8101", "03 6178"),
            ),
            KeyCase(
                "label keys in a different order, with an unknown label",
                LabeledRawBetweenFields.serializer(),
                // {3: "x", 9: 0, 2: 1(1_1), 1: 1}
                cborHex("A4", "03 6178", "09 00", "02 C1190001", "01 01"),
            ),
        ),
        nameFn = { it.name },
    ) - { case ->
        "the CborRaw field holds its exact slice" {
            decode(case.deserializer, case.input).raw.hex shouldBe tagged
        }

        "the fields around it decode" {
            val decoded = decode(case.deserializer, case.input)
            decoded.before shouldBe 1L
            decoded.after shouldBe "x"
        }
    }

    "a name key for a labelled element is rejected, since COSE labels are integers or text, never both" - {
        data(
            listOf(
                // {"before": 1, 2: 1(1_1), "after": "x"}
                "name keys for labelled fields" to cborHex("A3", "66 6265666F7265 01", "02 C1190001", "65 6166746572 6178"),
                // {1: 1, "zzz": 0, "raw": 1(1_1), 3: "x"}
                "a name key for the labelled CborRaw field" to
                    cborHex("A4", "01 01", "63 7A7A7A 00", "63 726177 C1190001", "03 6178"),
            ),
            nameFn = { it.first },
        ) test { (_, input) ->
            shouldThrow<SerializationException> { decode(LabeledRawBetweenFields.serializer(), input) }
        }
    }

    "a CborRaw inside a List keeps the exact bytes of every element" {
        // {"items": [1(1), 0_0, "a" with a one-byte length]}
        val input = cborHex("A1", "65 6974656D73", "83", "C101", "1800", "780161")
        decode(RawInList.serializer(), input).items.map { it.hex } shouldBe listOf("c101", "1800", "780161")
    }

    "a CborRaw as Map value keeps the exact bytes of every value" {
        // {"entries": {1: 1(1), -1: 0_0, 1000: [h'']}}
        val input = cborHex("A1", "67 656E7472696573", "A3", "01 C101", "20 1800", "1903E8 8140")
        decode(RawMapValues.serializer(), input).entries.mapValues { it.value.hex } shouldBe
                mapOf(1L to "c101", -1L to "1800", 1000L to "8140")
    }

    "a CborRaw as Map key keeps the exact bytes of every key" {
        // {"keys": {1(1): 1, 0_0: 2, "a" with a one-byte length: 3}}
        val input = cborHex("A1", "64 6B657973", "A3", "C101 01", "1800 02", "780161 03")
        decode(RawMapKeys.serializer(), input).keys.mapKeys { it.key.hex } shouldBe
                mapOf("c101" to 1L, "1800" to 2L, "780161" to 3L)
    }

    "a CborRaw in a @CborArray class keeps its exact bytes" {
        // {"array": [1, 1(1_1), "x"]}
        val input = cborHex("A1", "65 6172726179", "83", "01", "C1190001", "6178")
        decode(RawArrayHolder.serializer(), input).array shouldBe RawArrayClass(1, CborRaw.deserialize(cborHex(tagged)), "x")
    }

    "a nullable CborRaw field" - {
        "keeps the exact bytes when present" {
            decode(NullableRaw.serializer(), betweenFields(tagged)).raw.shouldNotBeNull().hex shouldBe tagged
        }

        "is null when null" {
            decode(NullableRaw.serializer(), betweenFields("F6")).raw.shouldBeNull()
        }

        "is null when absent" {
            // {"before": 1, "after": "x"}
            val input = cborHex("A2", "66 6265666F7265 01", "65 6166746572 6178")
            decode(NullableRaw.serializer(), input).raw.shouldBeNull()
        }
    }

    "a value class wrapping a CborRaw keeps its exact bytes" {
        // {"before": 1, "value": 1(1_1), "after": "x"}
        val input = cborHex("A3", "66 6265666F7265 01", "65 76616C7565 C1190001", "65 6166746572 6178")
        decode(RawValueHolder.serializer(), input).value.raw.hex shouldBe tagged
    }

    "a CborRaw in a sealed hierarchy keeps its exact bytes" {
        // {"shape": ["raw", {"raw": 1(1_1)}]}
        val input = cborHex("A1", "65 7368617065", "82", "63 726177", "A1 63 726177 C1190001")
        decode(RawShapeHolder.serializer(), input).shape shouldBe RawShapeRaw(CborRaw.deserialize(cborHex(tagged)))
    }

    "several CborRaw fields in one class keep their exact bytes" - {
        val expected = SeveralRaws(
            CborRaw.deserialize(cborHex("C101")),
            5,
            CborRaw.deserialize(cborHex("1800")),
            CborRaw.deserialize(cborHex("81D8184100")),
        )

        "in declaration order" {
            // {"first": 1(1), "middle": 5, "second": 0_0, "third": [24(h'00')]}
            val input = cborHex(
                "A4", "65 6669727374 C101", "66 6D6964646C65 05", "66 7365636F6E64 1800", "65 7468697264 81D8184100",
            )
            decode(SeveralRaws.serializer(), input) shouldBe expected
        }

        "in a different order" {
            // {"third": [24(h'00')], "second": 0_0, "middle": 5, "first": 1(1)}
            val input = cborHex(
                "A4", "65 7468697264 81D8184100", "66 7365636F6E64 1800", "66 6D6964646C65 05", "65 6669727374 C101",
            )
            decode(SeveralRaws.serializer(), input) shouldBe expected
        }
    }

    "a CborRaw nested in a class in a list in a class keeps its exact bytes" {
        // {"id": 7, "middle": {"leaves": [{"name": "a", "raw": 1(1)}, {"name": "b", "raw": 0_0}]}}
        val input = cborHex(
            "A2", "62 6964 07", "66 6D6964646C65",
            "A1", "66 6C6561766573", "82",
            "A2", "64 6E616D65 6161", "63 726177 C101",
            "A2", "64 6E616D65 6162", "63 726177 1800",
        )
        decode(DeepOuter.serializer(), input).middle.leaves.map { it.name to it.raw.hex } shouldBe
                listOf("a" to "c101", "b" to "1800")
    }

    "a serializer that requires a CborDecoder decodes when nested in a structure" {
        // {"inner": {"ids": ["a", "b"], "raw": 1(1)}}
        val input = cborHex("A1", "65 696E6E6572", "A2", "63 696473 82 6161 6162", "63 726177 C101")
        decode(CborOnlyOuter.serializer(), input) shouldBe
                CborOnlyOuter(CborOnlyInner(listOf("a", "b"), CborRaw.deserialize(cborHex("C101"))))
    }

    "a ByteStringWrapper" - {
        // {"before": 1, "raw": 1(1_1)}, 17 bytes
        val inner = cborHex("A2", "66 6265666F7265 01", "63 726177 C1190001")
        // {"wrapped": h'<inner>'}
        val input = cborHex("A1", "67 77726170706564", "51") + inner

        "keeps the exact bytes of a CborRaw in its wrapped value" {
            decode(WrappedRawHolder.serializer(), input).wrapped.value.raw.hex shouldBe tagged
        }

        "keeps its serialized bytes" {
            decode(WrappedRawHolder.serializer(), input).wrapped.serialized shouldBe inner
        }
    }

    data(
        "indefinite-length containers around a CborRaw field",
        listOf(
            KeyCase(
                "an indefinite-length class map",
                RawBetweenFields.serializer(),
                // {_ "before": 1, "raw": 1(1_1), "after": "x"}
                cborHex("BF", "66 6265666F7265 01", "63 726177 C1190001", "65 6166746572 6178", "FF"),
            ),
            KeyCase(
                "an indefinite-length class map with indefinite-length unknown entries on both sides",
                RawBetweenFields.serializer(),
                // {_ "zzz": [_ 1, {_ }], "before": 1, "raw": 1(1_1), (_ "yy", "y"): (_ h'00'), "after": "x"}
                cborHex(
                    "BF", "63 7A7A7A 9F01BFFFFF", "66 6265666F7265 01", "63 726177 C1190001",
                    "7F 627979 6179 FF 5F4100FF", "65 6166746572 6178", "FF",
                ),
            ),
            KeyCase(
                "an indefinite-length class map with label keys",
                LabeledRawBetweenFields.serializer(),
                // {_ 3: (_ "x"), 2: 1(1_1), 1: 1}
                cborHex("BF", "03 7F6178FF", "02 C1190001", "01 01", "FF"),
            ),
            KeyCase(
                "chunked text keys",
                RawBetweenFields.serializer(),
                // {(_ "bef", "ore"): 1, (_ "r", "aw"): 1(1_1), (_ "after"): "x"}
                cborHex(
                    "A3", "7F 63626566 636F7265 FF 01", "7F 6172 626177 FF C1190001", "7F 656166746572 FF 6178",
                ),
            ),
        ),
        nameFn = { it.name },
    ) - { case ->
        "the CborRaw field holds its exact slice" {
            decode(case.deserializer, case.input).raw.hex shouldBe tagged
        }

        "the fields around it decode" {
            val decoded = decode(case.deserializer, case.input)
            decoded.before shouldBe 1L
            decoded.after shouldBe "x"
        }
    }

    "indefinite-length collections holding CborRaw values" - {
        "a CborRaw inside an indefinite-length List keeps the exact bytes of every element" {
            // {"items": [_ 1(1), [_ 0_0], (_ "a")]}
            val input = cborHex("A1", "65 6974656D73", "9F", "C101", "9F1800FF", "7F6161FF", "FF")
            decode(RawInList.serializer(), input).items.map { it.hex } shouldBe listOf("c101", "9f1800ff", "7f6161ff")
        }

        "a CborRaw as value of an indefinite-length Map keeps the exact bytes of every value" {
            // {_ "entries": {_ 1: 1(1), -1: {_ }}}
            val input = cborHex("BF", "67 656E7472696573", "BF", "01 C101", "20 BFFF", "FF", "FF")
            decode(RawMapValues.serializer(), input).entries.mapValues { it.value.hex } shouldBe
                    mapOf(1L to "c101", -1L to "bfff")
        }

        "a CborRaw in an indefinite-length @CborArray class keeps its exact bytes" {
            // {"array": [_ 1, 1(1_1), "x"]}
            val input = cborHex("A1", "65 6172726179", "9F", "01", "C1190001", "6178", "FF")
            decode(RawArrayHolder.serializer(), input).array shouldBe
                    RawArrayClass(1, CborRaw.deserialize(cborHex(tagged)), "x")
        }

        "a CborRaw in a sealed hierarchy of indefinite-length containers keeps its exact bytes" {
            // {_ "shape": [_ "raw", {_ "raw": 1(1_1)}]}
            val input = cborHex("BF", "65 7368617065", "9F", "63 726177", "BF 63 726177 C1190001 FF", "FF", "FF")
            decode(RawShapeHolder.serializer(), input).shape shouldBe RawShapeRaw(CborRaw.deserialize(cborHex(tagged)))
        }

        "a CborRaw nested in indefinite-length containers at every level keeps its exact bytes" {
            // {_ "id": 7, "middle": {_ "leaves": [_ {_ "name": "a", "raw": 1(1)}, {_ "name": (_ "b"), "raw": [_ ]}]}}
            val input = cborHex(
                "BF", "62 6964 07", "66 6D6964646C65",
                "BF", "66 6C6561766573", "9F",
                "BF", "64 6E616D65 6161", "63 726177 C101", "FF",
                "BF", "64 6E616D65 7F6162FF", "63 726177 9FFF", "FF",
                "FF", "FF", "FF",
            )
            decode(DeepOuter.serializer(), input).middle.leaves.map { it.name to it.raw.hex } shouldBe
                    listOf("a" to "c101", "b" to "9fff")
        }
    }

    "a chunked ByteStringWrapper" - {
        // {"before": 1, "raw": 1(1_1)}, 17 bytes, in two chunks of 9 and 8 bytes
        val inner = cborHex("A2", "66 6265666F7265 01", "63 726177 C1190001")
        // {"wrapped": (_ h'<inner, first 9 bytes>', h'<inner, last 8 bytes>')}
        val input = cborHex("A1", "67 77726170706564", "5F", "49") + inner.copyOfRange(0, 9) +
                cborHex("48") + inner.copyOfRange(9, 17) + cborHex("FF")

        "keeps the exact bytes of a CborRaw in its wrapped value" {
            decode(WrappedRawHolder.serializer(), input).wrapped.value.raw.hex shouldBe tagged
        }

        "keeps the joined content as its serialized bytes" {
            decode(WrappedRawHolder.serializer(), input).wrapped.serialized shouldBe inner
        }
    }

    data(
        "without CborRaw fields, StructuredCose decodes like the plain Cbor underneath it",
        listOf<PlainShape<*>>(
            plainShape("fields with names", PlainFields.serializer(), PlainFields(-3, "x", true, 1.5)),
            plainShape("fields with labels", PlainLabeled.serializer(), PlainLabeled(1000, "y")),
            plainShape(
                "lists and maps",
                PlainContainers.serializer(),
                PlainContainers(
                    listOf(PlainFields(1, "a", false, -0.25), PlainFields(Long.MAX_VALUE, "", true, 1e300)),
                    mapOf("a" to 1L, "b" to Long.MIN_VALUE),
                    mapOf(1L to "one", -1L to "minus one"),
                ),
            ),
            plainShape("nullable fields", PlainNullables.serializer(), PlainNullables(present = "p")),
            plainShape("a @CborArray class", PlainArray.serializer(), PlainArray(1, "two", listOf(3, 4))),
            plainShape("value and key tags", PlainTagged.serializer(), PlainTagged(42, "tagged")),
            plainShape(
                "a sealed hierarchy",
                PlainPolymorphic.serializer(),
                PlainPolymorphic(listOf(PlainSealed.A(1), PlainSealed.B("b"))),
            ),
            PlainShape(
                "indefinite-length containers and chunked strings, also nested",
                PlainContainers.serializer(),
                // {_ "list": [_ {_ "number": 1, "text": (_ "a", "b"), "flag": false, "real": 1.5}],
                //    "map": {_ (_ "k"): 2}, "longKeys": {_ 3: (_ "c", "")}}
                cborHex(
                    "BF", "64 6C697374", "9F", "BF", "66 6E756D626572 01", "64 74657874 7F 6161 6162 FF",
                    "64 666C6167 F4", "64 7265616C F93E00", "FF", "FF",
                    "63 6D6170", "BF", "7F616BFF 02", "FF",
                    "68 6C6F6E674B657973", "BF", "03 7F616360FF", "FF", "FF",
                ),
            ),
            PlainShape(
                "unknown keys and a different key order",
                PlainFields.serializer(),
                // {"real": 1.5, "zz": [1, {2: 3}], "flag": true, "text": "x", 9: h'00', "number": 1}
                cborHex(
                    "A6", "64 7265616C F93E00", "62 7A7A 82 01 A10203", "64 666C6167 F5", "64 74657874 6178",
                    "09 4100", "66 6E756D626572 01",
                ),
            ),
        ),
        nameFn = { it.name },
    ) test { shape ->
        shape.decodedByStructuredCose() shouldBe shape.decodedByCbor()
    }

    data(
        "a CborRaw holding a string without chunks cannot be decoded, because kotlinx cannot consume it (documented " +
            "limitation)",
        listOf("(_ ) as byte string" to "5fff", "(_ ) as text string" to "7fff", "[(_ )]" to "815fff"),
        nameFn = { (name, hex) -> "$name ($hex)" },
    ) - { (_, hex) ->
        "CborRaw accepts it" {
            CborRaw.deserialize(cborHex(hex)).hex shouldBe hex
        }

        "StructuredCose rejects it" {
            shouldThrow<SerializationException> { decode(RawBetweenFields.serializer(), betweenFields(hex)) }
        }
    }

    "a CborRaw holding undefined cannot be decoded, because kotlinx cannot consume undefined (documented limitation)" {
        shouldThrow<SerializationException> { decode(RawBetweenFields.serializer(), betweenFields("F7")) }
    }
}
