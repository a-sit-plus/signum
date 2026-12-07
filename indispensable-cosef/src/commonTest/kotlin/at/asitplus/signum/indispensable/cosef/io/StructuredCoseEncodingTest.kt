@file:OptIn(ExperimentalSerializationApi::class, SignumInternals::class)

package at.asitplus.signum.indispensable.cosef.io

import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.TestCoseHeader
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.SerializationStrategy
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

// Inputs and expected outputs are built by hand. The comment above each is its diagnostic notation (RFC 8949,
// Section 8). A suffix _0, _1, _2 or _3 marks an argument written with 1, 2, 4 or 8 bytes although a shorter form
// exists (RFC 8949, Appendix G.2), e.g. 0_0 is 0x1800 and 24_1 is 0x190018.
//
// Bytes are compared as lowercase hex, so that a failure shows the encoding and not only the value.

/** Joins hex segments (spaces inside a segment are ignored) into the bytes they spell. */
private fun cborHex(vararg segments: String): ByteArray = segments.joinToString("").replace(" ", "").hexToByteArray()

/** The single data item spelled by [segments], as a [CborRaw]. */
private fun raw(vararg segments: String): CborRaw = CborRaw.deserialize(cborHex(*segments))

private val ByteArray.hex: String get() = toHexString()

private fun <T> encode(serializer: SerializationStrategy<T>, value: T): ByteArray =
    coseCompliantSerializer.encodeToByteArray(serializer, value)

/** Decodes [input] with [coseCompliantSerializer] and encodes the result again. */
private fun <T> reencode(serializer: KSerializer<T>, input: ByteArray): ByteArray =
    encode(serializer, coseCompliantSerializer.decodeFromByteArray(serializer, input))

/** `{"before": 1, "raw": <rawHex>, "after": "x"}` */
private fun betweenFields(rawHex: String) = cborHex("A3", "66 6265666F7265 01", "63 726177", rawHex, "65 6166746572 6178")

/**
 * One input that decodes with [serializer] and must encode to exactly [expected]: the input itself unless the
 * encoding is canonical in a way the input is not (unknown keys, key order, omitted defaults).
 */
private class EncRoundTrip<T>(
    val name: String,
    val serializer: KSerializer<T>,
    val input: ByteArray,
    val expected: ByteArray = input,
) {
    fun reencoded(): ByteArray = reencode(serializer, input)
}

private class EncCase(val name: String, val hex: String)

@Serializable
private data class EncRawBetweenFields(
    val before: Long,
    @Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw,
    val after: String,
)

@Serializable
private data class EncLabeledRawBetweenFields(
    @CborLabel(1) @SerialName("before") val before: Long,
    @CborLabel(2) @SerialName("raw") @Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw,
    @CborLabel(3) @SerialName("after") val after: String,
)

@Serializable
private data class EncSignedRawHolder(val label: String, val sign: CoseSign1.Raw)

@Serializable
private data class EncSignedTypedHolder(val label: String, val sign: CoseSign1<TestCoseHeader, ByteArray>)

@Serializable
private data class EncRawInList(val items: List<@Serializable(with = CborRaw.InlineSerializer::class) CborRaw>)

@Serializable
private data class EncRawMapValues(
    val entries: Map<Long, @Serializable(with = CborRaw.InlineSerializer::class) CborRaw>,
)

@Serializable
private data class EncRawMapKeys(val keys: Map<@Serializable(with = CborRaw.InlineSerializer::class) CborRaw, Long>)

@Serializable
@CborArray
private data class EncRawArrayClass(
    val first: Long,
    @Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw,
    val last: String,
)

@Serializable
private data class EncRawArrayHolder(val array: EncRawArrayClass)

@Serializable
private data class EncNullableRaw(
    val before: Long,
    @Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw? = null,
    val after: String,
)

@Serializable
private data class EncNullableRawNoDefault(
    val before: Long,
    @Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw?,
    val after: String,
)

@JvmInline
@Serializable
private value class EncRawValue(@Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw)

@Serializable
private data class EncRawValueHolder(val before: Long, val value: EncRawValue, val after: String)

@Serializable
private sealed interface EncRawShape

@Serializable
@SerialName("raw")
private data class EncRawShapeRaw(@Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw) : EncRawShape

@Serializable
@SerialName("text")
private data class EncRawShapeText(val text: String) : EncRawShape

@Serializable
private data class EncRawShapeHolder(val shape: EncRawShape)

@Serializable
private data class EncSeveralRaws(
    @Serializable(with = CborRaw.InlineSerializer::class) val first: CborRaw,
    val middle: Long,
    @Serializable(with = CborRaw.InlineSerializer::class) val second: CborRaw,
    @Serializable(with = CborRaw.InlineSerializer::class) val third: CborRaw,
)

@Serializable
private data class EncDeepLeaf(val name: String, @Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw)

@Serializable
private data class EncDeepMiddle(val leaves: List<EncDeepLeaf>)

@Serializable
private data class EncDeepOuter(val id: Long, val middle: EncDeepMiddle)

/** Like vck's `CborOnlyIdentifierListSerializer`: refuses to work with anything but a CBOR decoder or encoder. */
private object EncCborOnlyStringListSerializer : KSerializer<List<String>> {
    private val delegate = ListSerializer(String.serializer())
    override val descriptor: SerialDescriptor = SerialDescriptor("EncCborOnlyStringList", delegate.descriptor)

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
private data class EncCborOnlyInner(
    @Serializable(with = EncCborOnlyStringListSerializer::class) val ids: List<String>,
    @Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw,
)

@Serializable
private data class EncCborOnlyOuter(val inner: EncCborOnlyInner)

@Serializable
private data class EncWrappedRaw(val before: Long, @Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw)

@Serializable
private data class EncWrappedRawHolder(val wrapped: ByteStringWrapper<EncWrappedRaw>)

@Serializable
private data class EncValueTaggedRaw(
    val before: Long,
    @ValueTags(1u) @Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw,
)

@Serializable
private data class EncDefaultsAroundRaw(
    val skippedBefore: Long = 0,
    val kept: Long,
    @Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw,
    val skippedAfter: String = "",
    val last: Long,
)

/** Plain values whose encodings look like stand-ins (`null`, `{}`) next to raw values with the same bytes. */
@Serializable
private data class EncLookalikes(
    val nothing: Long?,
    @Serializable(with = CborRaw.InlineSerializer::class) val first: CborRaw,
    val empty: Map<Long, Long>,
    @Serializable(with = CborRaw.InlineSerializer::class) val second: CborRaw,
    @Serializable(with = CborRaw.InlineSerializer::class) val third: CborRaw,
    @Serializable(with = CborRaw.InlineSerializer::class) val fourth: CborRaw,
)

// Classes without CborRaw fields, for comparing StructuredCose with the plain Cbor underneath it.

@Serializable
private data class EncPlainFields(val number: Long, val text: String, val flag: Boolean, val real: Double)

@Serializable
private data class EncPlainLabeled(@CborLabel(1) val number: Long, @CborLabel(2) val text: String)

@Serializable
private data class EncPlainContainers(
    val list: List<EncPlainFields>,
    val map: Map<String, Long>,
    val longKeys: Map<Long, String>,
)

@Serializable
private data class EncPlainNullables(
    val present: String? = null,
    val absent: Long? = null,
    val nested: EncPlainLabeled? = null,
)

@Serializable
@CborArray
private data class EncPlainArray(val first: Long, val second: String, val third: List<Long>)

@Serializable
private data class EncPlainTagged(@ValueTags(1u) val number: Long, @KeyTags(2u) val text: String)

@Serializable
private sealed class EncPlainSealed {
    @Serializable
    @SerialName("a")
    data class A(val a: Long) : EncPlainSealed()

    @Serializable
    @SerialName("b")
    data class B(val b: String) : EncPlainSealed()
}

@Serializable
private data class EncPlainPolymorphic(val items: List<EncPlainSealed>)

@Serializable
private data class EncPlainWrapped(val wrapped: ByteStringWrapper<EncPlainLabeled>)

/** One value of a class without [CborRaw] fields, encoded with both formats. */
private class EncPlainShape<T>(val name: String, val serializer: KSerializer<T>, val value: T) {
    fun encodedByStructuredCose(): ByteArray = coseCompliantSerializer.encodeToByteArray(serializer, value)
    fun encodedByCbor(): ByteArray = structuredCose.cbor.encodeToByteArray(serializer, value)
}

val StructuredCoseEncodingTest by matrixSuite {

    data(
        "an embedded CborRaw re-encodes byte-exact as",
        listOf(
            EncCase("0_0", "1800"),
            EncCase("1_1", "190001"),
            EncCase("1_2", "1a00000001"),
            EncCase("1_3", "1b0000000000000001"),
            EncCase("-1_0", "3800"),
            EncCase("a byte string with a one-byte length, h'FF'", "5801ff"),
            EncCase("a text string with a two-byte length, \"a\"", "79000161"),
            EncCase("an array with a one-byte count, [1]", "980101"),
            EncCase("a map with a one-byte count, {1: 2}", "b8010102"),
            EncCase("a tag with a one-byte number, 1(1)", "d80101"),
            EncCase("a tag with a four-byte number, 65536(1)", "da0001000001"),
            EncCase("nested tags, 1(24(0_0))", "c1d8181800"),
            EncCase("a tagged map with non-preferred entries, 1({1_0: 2_1})", "c1a11801190002"),
            EncCase("1.0 as a single-precision float", "fa3f800000"),
            EncCase("1.0 as a double-precision float", "fb3ff0000000000000"),
            EncCase("an indefinite-length array, [_ 1, 0_0]", "9f011800ff"),
            EncCase("an empty indefinite-length array, [_ ]", "9fff"),
            EncCase("an indefinite-length map, {_ 1: [_ ]}", "bf019fffff"),
            EncCase("a chunked byte string, (_ h'01', h'')", "5f410140ff"),
            EncCase("a chunked text string, (_ \"a\", \"b\")", "7f61616162ff"),
            EncCase("a tagged indefinite-length map, 1({_ \"x\": (_ h'00')})", "c1bf61785f4100ffff"),
            EncCase("a definite-length array holding indefinite-length items, [[_ ], {_ }]", "829fffbfff"),
        ),
        nameFn = { "${it.name} (${it.hex})" },
    ) test { case ->
        val input = betweenFields(case.hex)
        reencode(EncRawBetweenFields.serializer(), input).hex shouldBe input.hex
    }

    // 1(1_1), tagged and non-preferred, so that any rebuilt or misplaced slice shows
    val tagged = "C1190001"

    // The vector of CoseStructureSerializationTest, embedded:
    // {"label": "x", "sign": [h'A10126', {-65537: 1(1), "p": 24_1}, h'', h'0102']}
    val embeddedSign1 = cborHex(
        "A2", "65 6C6162656C", "61 78", "64 7369676E",
        "84", "43 A10126", "A2 3A00010000 C101 6170 190018", "40", "42 0102",
    )

    data(
        "decoding, then encoding gives back the exact input for a CborRaw as",
        listOf<EncRoundTrip<*>>(
            EncRoundTrip(
                "List elements",
                EncRawInList.serializer(),
                // {"items": [1(1), 0_0, "a" with a one-byte length]}
                cborHex("A1", "65 6974656D73", "83", "C101", "1800", "780161"),
            ),
            EncRoundTrip(
                "Map values",
                EncRawMapValues.serializer(),
                // {"entries": {1: 1(1), -1: 0_0, 1000: [h'']}}
                cborHex("A1", "67 656E7472696573", "A3", "01 C101", "20 1800", "1903E8 8140"),
            ),
            EncRoundTrip(
                "Map keys",
                EncRawMapKeys.serializer(),
                // {"keys": {1(1): 1, 0_0: 2, "a" with a one-byte length: 3}}
                cborHex("A1", "64 6B657973", "A3", "C101 01", "1800 02", "780161 03"),
            ),
            EncRoundTrip(
                "an element of a @CborArray class",
                EncRawArrayHolder.serializer(),
                // {"array": [1, 1(1_1), "x"]}
                cborHex("A1", "65 6172726179", "83", "01", "C1190001", "6178"),
            ),
            EncRoundTrip("a present nullable field", EncNullableRaw.serializer(), betweenFields("C1190001")),
            EncRoundTrip(
                "a null nullable field without default",
                EncNullableRawNoDefault.serializer(),
                betweenFields("F6"),
            ),
            EncRoundTrip(
                "an absent nullable field with a null default",
                EncNullableRaw.serializer(),
                // {"before": 1, "after": "x"}
                cborHex("A2", "66 6265666F7265 01", "65 6166746572 6178"),
            ),
            EncRoundTrip(
                "the value of a value class",
                EncRawValueHolder.serializer(),
                // {"before": 1, "value": 1(1_1), "after": "x"}
                cborHex("A3", "66 6265666F7265 01", "65 76616C7565 C1190001", "65 6166746572 6178"),
            ),
            EncRoundTrip(
                "a field of a polymorphic value in a sealed hierarchy",
                EncRawShapeHolder.serializer(),
                // {"shape": ["raw", {"raw": 1(1_1)}]}
                cborHex("A1", "65 7368617065", "82", "63 726177", "A1 63 726177 C1190001"),
            ),
            EncRoundTrip(
                "several fields of one class",
                EncSeveralRaws.serializer(),
                // {"first": 1(1), "middle": 5, "second": 0_0, "third": [24(h'00')]}
                cborHex(
                    "A4", "65 6669727374 C101", "66 6D6964646C65 05", "66 7365636F6E64 1800", "65 7468697264 81D8184100",
                ),
            ),
            EncRoundTrip(
                "fields of classes in a list in a class",
                EncDeepOuter.serializer(),
                // {"id": 7, "middle": {"leaves": [{"name": "a", "raw": 1(1)}, {"name": "b", "raw": 0_0}]}}
                cborHex(
                    "A2", "62 6964 07", "66 6D6964646C65",
                    "A1", "66 6C6561766573", "82",
                    "A2", "64 6E616D65 6161", "63 726177 C101",
                    "A2", "64 6E616D65 6162", "63 726177 1800",
                ),
            ),
            EncRoundTrip(
                "the root value",
                CborRaw.InlineSerializer,
                // 1({1_0: 2_1})
                cborHex("C1 A1 1801 190002"),
            ),
            EncRoundTrip(
                "a field with label keys",
                EncLabeledRawBetweenFields.serializer(),
                // {1: 1, 2: 1(1_1), 3: "x"}
                cborHex("A3", "01 01", "02 C1190001", "03 6178"),
            ),
            EncRoundTrip(
                "the unprotected header of an embedded COSE_Sign1.Raw, with a tagged parameter",
                EncSignedRawHolder.serializer(),
                embeddedSign1,
            ),
            EncRoundTrip(
                "the unprotected header of an embedded typed COSE_Sign1, with a tagged parameter",
                EncSignedTypedHolder.serializer(),
                embeddedSign1,
            ),
        ),
        nameFn = { it.name },
    ) test { case ->
        case.reencoded().hex shouldBe case.expected.hex
    }

    data(
        "class map keys around a CborRaw field: re-encoding drops unknown keys, writes declaration order and keeps " +
            "the CborRaw byte-exact for",
        listOf<EncRoundTrip<*>>(
            EncRoundTrip(
                "an unknown name key before it",
                EncRawBetweenFields.serializer(),
                // {"before": 1, "zzz": 1(2), "raw": 1(1_1), "after": "x"}
                cborHex("A4", "66 6265666F7265 01", "63 7A7A7A C102", "63 726177 C1190001", "65 6166746572 6178"),
                betweenFields("C1190001"),
            ),
            EncRoundTrip(
                "an unknown name key after it",
                EncRawBetweenFields.serializer(),
                // {"before": 1, "raw": 1(1_1), "zzz": {1: 2}, "after": "x"}
                cborHex("A4", "66 6265666F7265 01", "63 726177 C1190001", "63 7A7A7A A10102", "65 6166746572 6178"),
                betweenFields("C1190001"),
            ),
            EncRoundTrip(
                "unknown name and integer keys on both sides",
                EncRawBetweenFields.serializer(),
                // {"zzz": h'00', "before": 1, 99: "q", "raw": 1(1_1), "yyy": 1(2), "after": "x", 100: null}
                cborHex(
                    "A7", "63 7A7A7A 4100", "66 6265666F7265 01", "1863 6171", "63 726177 C1190001",
                    "63 797979 C102", "65 6166746572 6178", "1864 F6",
                ),
                betweenFields("C1190001"),
            ),
            EncRoundTrip(
                "name keys in reverse order",
                EncRawBetweenFields.serializer(),
                // {"after": "x", "raw": 1(1_1), "before": 1}
                cborHex("A3", "65 6166746572 6178", "63 726177 C1190001", "66 6265666F7265 01"),
                betweenFields("C1190001"),
            ),
            EncRoundTrip(
                "label keys with unknown labels on both sides",
                EncLabeledRawBetweenFields.serializer(),
                // {1: 1, 7: 1(2), 2: 1(1_1), -1: [1], 3: "x"}
                cborHex("A5", "01 01", "07 C102", "02 C1190001", "20 8101", "03 6178"),
                // {1: 1, 2: 1(1_1), 3: "x"}
                cborHex("A3", "01 01", "02 C1190001", "03 6178"),
            ),
            EncRoundTrip(
                "label keys in a different order, with an unknown label",
                EncLabeledRawBetweenFields.serializer(),
                // {3: "x", 9: 0, 2: 1(1_1), 1: 1}
                cborHex("A4", "03 6178", "09 00", "02 C1190001", "01 01"),
                // {1: 1, 2: 1(1_1), 3: "x"}
                cborHex("A3", "01 01", "02 C1190001", "03 6178"),
            ),
            EncRoundTrip(
                "name and label keys mixed",
                EncLabeledRawBetweenFields.serializer(),
                // {"before": 1, 2: 1(1_1), "after": "x"}
                cborHex("A3", "66 6265666F7265 01", "02 C1190001", "65 6166746572 6178"),
                // {1: 1, 2: 1(1_1), 3: "x"}
                cborHex("A3", "01 01", "02 C1190001", "03 6178"),
            ),
            EncRoundTrip(
                "a name key for the CborRaw field among label keys and an unknown name key",
                EncLabeledRawBetweenFields.serializer(),
                // {1: 1, "zzz": 0, "raw": 1(1_1), 3: "x"}
                cborHex("A4", "01 01", "63 7A7A7A 00", "63 726177 C1190001", "03 6178"),
                // {1: 1, 2: 1(1_1), 3: "x"}
                cborHex("A3", "01 01", "02 C1190001", "03 6178"),
            ),
            EncRoundTrip(
                "several CborRaw fields in a different order",
                EncSeveralRaws.serializer(),
                // {"third": [24(h'00')], "second": 0_0, "middle": 5, "first": 1(1)}
                cborHex(
                    "A4", "65 7468697264 81D8184100", "66 7365636F6E64 1800", "66 6D6964646C65 05", "65 6669727374 C101",
                ),
                // {"first": 1(1), "middle": 5, "second": 0_0, "third": [24(h'00')]}
                cborHex(
                    "A4", "65 6669727374 C101", "66 6D6964646C65 05", "66 7365636F6E64 1800", "65 7468697264 81D8184100",
                ),
            ),
        ),
        nameFn = { it.name },
    ) test { case ->
        case.reencoded().hex shouldBe case.expected.hex
    }

    data(
        "indefinite-length containers around a CborRaw: re-encoding writes them with definite lengths and keeps " +
            "the CborRaw byte-exact for",
        listOf<EncRoundTrip<*>>(
            EncRoundTrip(
                "an indefinite-length class map",
                EncRawBetweenFields.serializer(),
                // {_ "before": 1, "raw": [_ 1(1_1)], "after": (_ "x")}
                cborHex("BF", "66 6265666F7265 01", "63 726177 9FC1190001FF", "65 6166746572 7F6178FF", "FF"),
                betweenFields("9FC1190001FF"),
            ),
            EncRoundTrip(
                "an indefinite-length List",
                EncRawInList.serializer(),
                // {_ "items": [_ 1(1), [_ 0_0], (_ "a")]}
                cborHex("BF", "65 6974656D73", "9F", "C101", "9F1800FF", "7F6161FF", "FF", "FF"),
                // {"items": [1(1), [_ 0_0], (_ "a")]}
                cborHex("A1", "65 6974656D73", "83", "C101", "9F1800FF", "7F6161FF"),
            ),
            EncRoundTrip(
                "an indefinite-length Map",
                EncRawMapValues.serializer(),
                // {"entries": {_ 1: 1(1), -1: {_ }}}
                cborHex("A1", "67 656E7472696573", "BF", "01 C101", "20 BFFF", "FF"),
                // {"entries": {1: 1(1), -1: {_ }}}
                cborHex("A1", "67 656E7472696573", "A2", "01 C101", "20 BFFF"),
            ),
            EncRoundTrip(
                "an indefinite-length @CborArray class",
                EncRawArrayHolder.serializer(),
                // {"array": [_ 1, (_ h'00'), "x"]}
                cborHex("A1", "65 6172726179", "9F", "01", "5F4100FF", "6178", "FF"),
                // {"array": [1, (_ h'00'), "x"]}
                cborHex("A1", "65 6172726179", "83", "01", "5F4100FF", "6178"),
            ),
            EncRoundTrip(
                "fields of classes in indefinite-length containers at every level",
                EncDeepOuter.serializer(),
                // {_ "id": 7, "middle": {_ "leaves": [_ {_ "name": "a", "raw": 1(1)}, {_ "name": (_ "b"), "raw": [_ ]}]}}
                cborHex(
                    "BF", "62 6964 07", "66 6D6964646C65",
                    "BF", "66 6C6561766573", "9F",
                    "BF", "64 6E616D65 6161", "63 726177 C101", "FF",
                    "BF", "64 6E616D65 7F6162FF", "63 726177 9FFF", "FF",
                    "FF", "FF", "FF",
                ),
                // {"id": 7, "middle": {"leaves": [{"name": "a", "raw": 1(1)}, {"name": "b", "raw": [_ ]}]}}
                cborHex(
                    "A2", "62 6964 07", "66 6D6964646C65",
                    "A1", "66 6C6561766573", "82",
                    "A2", "64 6E616D65 6161", "63 726177 C101",
                    "A2", "64 6E616D65 6162", "63 726177 9FFF",
                ),
            ),
        ),
        nameFn = { it.name },
    ) test { case ->
        case.reencoded().hex shouldBe case.expected.hex
    }

    "a null CborRaw field with a null default is omitted on encoding, as encodeDefaults = false prescribes" {
        // {"before": 1, "after": "x"}
        reencode(EncNullableRaw.serializer(), betweenFields("F6")).hex shouldBe
                cborHex("A2", "66 6265666F7265 01", "65 6166746572 6178").hex
    }

    "a COSE_Sign1 parsed on its own encodes byte-exact when embedded in another class" {
        // [h'A10126', {-65537: 1(1), "p": 24_1}, h'', h'0102']
        val sign1 = CoseSign1.Raw(cborHex("84", "43 A10126", "A2 3A00010000 C101 6170 190018", "40", "42 0102"))
        encode(EncSignedRawHolder.serializer(), EncSignedRawHolder("x", sign1)).hex shouldBe embeddedSign1.hex
    }

    "a serializer that requires a CborEncoder encodes when nested in a structure" {
        val value = EncCborOnlyOuter(EncCborOnlyInner(listOf("a", "b"), raw("C101")))
        // {"inner": {"ids": ["a", "b"], "raw": 1(1)}}
        encode(EncCborOnlyOuter.serializer(), value).hex shouldBe
                cborHex("A1", "65 696E6E6572", "A2", "63 696473 82 6161 6162", "63 726177 C101").hex
    }

    "raw values equal to a stand-in (null, {}) or to each other, next to plain null and {}, encode byte-exact" {
        val value = EncLookalikes(
            nothing = null,
            first = raw("1800"),
            empty = emptyMap(),
            second = raw("F6"),
            third = raw("A0"),
            fourth = raw("1800"),
        )
        // {"nothing": null, "first": 0_0, "empty": {}, "second": null, "third": {}, "fourth": 0_0}
        encode(EncLookalikes.serializer(), value).hex shouldBe cborHex(
            "A6", "67 6E6F7468696E67 F6", "65 6669727374 1800", "65 656D707479 A0", "66 7365636F6E64 F6",
            "65 7468697264 A0", "66 666F75727468 1800",
        ).hex
    }

    "fields skipped by encodeDefaults = false around a CborRaw field" - {
        // {"kept": 1, "raw": 1(1_1), "last": 2}
        val withoutDefaults = cborHex("A3", "64 6B657074 01", "63 726177 C1190001", "64 6C617374 02")

        "are left out, and the CborRaw is spliced byte-exact" {
            val value = EncDefaultsAroundRaw(kept = 1, raw = raw(tagged), last = 2)
            encode(EncDefaultsAroundRaw.serializer(), value).hex shouldBe withoutDefaults.hex
        }

        "are written when set, and the CborRaw is spliced byte-exact" {
            val value =
                EncDefaultsAroundRaw(skippedBefore = 5, kept = 1, raw = raw(tagged), skippedAfter = "y", last = 2)
            // {"skippedBefore": 5, "kept": 1, "raw": 1(1_1), "skippedAfter": "y", "last": 2}
            encode(EncDefaultsAroundRaw.serializer(), value).hex shouldBe cborHex(
                "A5", "6D 736B69707065644265666F7265 05", "64 6B657074 01", "63 726177 C1190001",
                "6C 736B69707065644166746572 6179", "64 6C617374 02",
            ).hex
        }

        "decode, then encode back to the exact input when left out" {
            reencode(EncDefaultsAroundRaw.serializer(), withoutDefaults).hex shouldBe withoutDefaults.hex
        }
    }

    "a CborRaw field with @ValueTags(1)" - {
        "re-encodes byte-exact when the CborRaw carries the tag" {
            // {"before": 1, "raw": 1(1_1)}
            val input = cborHex("A2", "66 6265666F7265 01", "63 726177 C1190001")
            reencode(EncValueTaggedRaw.serializer(), input).hex shouldBe input.hex
        }

        "encodes byte-exact when the CborRaw carries further tags after it" {
            // {"before": 1, "raw": 1(2(1_1))}
            encode(EncValueTaggedRaw.serializer(), EncValueTaggedRaw(1, raw("C1C2190001"))).hex shouldBe
                    cborHex("A2", "66 6265666F7265 01", "63 726177 C1C2190001").hex
        }

        "writes the field's tag in front of a CborRaw that carries no tag" {
            // {"before": 1, "raw": 1(1_1)}
            encode(EncValueTaggedRaw.serializer(), EncValueTaggedRaw(1, raw("190001"))).hex shouldBe
                    cborHex("A2", "66 6265666F7265 01", "63 726177 C1190001").hex
        }

        "writes the field's tag in front of a CborRaw that carries a different tag" {
            // {"before": 1, "raw": 1(2(1_1))}
            encode(EncValueTaggedRaw.serializer(), EncValueTaggedRaw(1, raw("C2190001"))).hex shouldBe
                    cborHex("A2", "66 6265666F7265 01", "63 726177 C1C2190001").hex
        }
    }

    "a ByteStringWrapper" - {
        // {"before": 1, "raw": 1(1_1)}, 17 bytes, as a byte string in {"wrapped": h'…'}
        val expected = cborHex("A1", "67 77726170706564", "51", "A2", "66 6265666F7265 01", "63 726177 C1190001")

        "built from a value has its CborRaw spliced byte-exact into the wrapped bytes by the nested encoding" {
            val value = EncWrappedRawHolder(ByteStringWrapper(EncWrappedRaw(1, raw(tagged))))
            encode(EncWrappedRawHolder.serializer(), value).hex shouldBe expected.hex
        }

        "decoded re-encodes byte-exact" {
            reencode(EncWrappedRawHolder.serializer(), expected).hex shouldBe expected.hex
        }
    }

    data(
        "without CborRaw fields, StructuredCose encodes like the plain Cbor underneath it",
        listOf<EncPlainShape<*>>(
            EncPlainShape("fields with names", EncPlainFields.serializer(), EncPlainFields(-3, "x", true, 1.5)),
            EncPlainShape("fields with labels", EncPlainLabeled.serializer(), EncPlainLabeled(1000, "y")),
            EncPlainShape(
                "lists and maps",
                EncPlainContainers.serializer(),
                EncPlainContainers(
                    listOf(EncPlainFields(1, "a", false, -0.25), EncPlainFields(Long.MAX_VALUE, "", true, 1e300)),
                    mapOf("a" to 1L, "b" to Long.MIN_VALUE),
                    mapOf(1L to "one", -1L to "minus one"),
                ),
            ),
            EncPlainShape("nullable fields", EncPlainNullables.serializer(), EncPlainNullables(present = "p")),
            EncPlainShape("a @CborArray class", EncPlainArray.serializer(), EncPlainArray(1, "two", listOf(3, 4))),
            EncPlainShape("value and key tags", EncPlainTagged.serializer(), EncPlainTagged(42, "tagged")),
            EncPlainShape(
                "a sealed hierarchy",
                EncPlainPolymorphic.serializer(),
                EncPlainPolymorphic(listOf(EncPlainSealed.A(1), EncPlainSealed.B("b"))),
            ),
            EncPlainShape(
                "a ByteStringWrapper",
                EncPlainWrapped.serializer(),
                EncPlainWrapped(ByteStringWrapper(EncPlainLabeled(7, "w"))),
            ),
        ),
        nameFn = { it.name },
    ) test { shape ->
        shape.encodedByStructuredCose().hex shouldBe shape.encodedByCbor().hex
    }

    "encoding the same value twice gives identical bytes" {
        val value = EncDeepOuter(
            7,
            EncDeepMiddle(
                listOf(EncDeepLeaf("a", raw("F6")), EncDeepLeaf("b", raw(tagged)), EncDeepLeaf("c", raw("F6"))),
            ),
        )
        encode(EncDeepOuter.serializer(), value).hex shouldBe encode(EncDeepOuter.serializer(), value).hex
    }
}
