package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.cosef.io.unwrapEmbeddedOrNull
import at.asitplus.signum.internals.test.cborDataItem
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.property.Arb
import io.matthewnelson.encoding.base16.Base16
import io.matthewnelson.encoding.core.Decoder.Companion.decodeToByteArray
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray

private fun hex(s: String) = s.replace(" ", "").uppercase().decodeToByteArray(Base16())
private fun raw(s: String) = CborRaw.deserialize(hex(s))

/**
 * An indefinite-length item: its [hex], its [definite]-length form, its [diagnostic] notation, and [value], which reads
 * it through the accessors and must give [expected].
 */
private class IndefiniteCase(
    val name: String,
    val hex: String,
    val definite: String,
    val diagnostic: String,
    val expected: Any?,
    val value: CborRaw.() -> Any?,
)

@Serializable
private data class RawHolder(
    val name: String,
    @Serializable(with = CborRaw.ByteStringSerializer::class)
    val content: CborRaw,
)

val CborRawTest by matrixSuite {

    "unsigned integers" {
        raw("00").run { type shouldBe CborRaw.Type.UNSIGNED_INT; long() shouldBe 0L }
        raw("17").long() shouldBe 23L
        raw("1818").long() shouldBe 24L
        raw("1b7fffffffffffffff").long() shouldBe Long.MAX_VALUE
        raw("1bffffffffffffffff").run {
            type shouldBe CborRaw.Type.UNSIGNED_INT
            shouldThrow<SerializationException> { long() }
            toString() shouldBe "18446744073709551615"
        }
    }

    "negative integers" {
        raw("20").run { type shouldBe CborRaw.Type.NEGATIVE_INT; long() shouldBe -1L }
        raw("3863").long() shouldBe -100L
        raw("3b7fffffffffffffff").long() shouldBe Long.MIN_VALUE
        raw("3bffffffffffffffff").run {
            shouldThrow<SerializationException> { long() }
            toString() shouldBe "-18446744073709551616"
        }
    }

    "byte and text strings" {
        raw("43010203").run {
            type shouldBe CborRaw.Type.BYTE_STRING
            bytes() shouldBe byteArrayOf(1, 2, 3)
            toString() shouldBe "h'010203'"
            shouldThrow<SerializationException> { text() }
        }
        raw("40").bytes() shouldBe byteArrayOf()
        raw("63616263").run {
            type shouldBe CborRaw.Type.TEXT_STRING
            text() shouldBe "abc"
            toString() shouldBe "\"abc\""
            shouldThrow<SerializationException> { bytes() }
        }
        raw("64f09f9880").text() shouldBe "😀"
    }

    "arrays and maps" {
        raw("83010203").run {
            type shouldBe CborRaw.Type.ARRAY
            items().map { it.long() } shouldBe listOf(1L, 2L, 3L)
            shouldThrow<SerializationException> { entries() }
        }
        raw("80").items().shouldBeEmpty()
        raw("a2016361626320f5").run {
            type shouldBe CborRaw.Type.MAP
            entries().size shouldBe 2
            get(1)!!.text() shouldBe "abc"
            get(-1)!!.bool() shouldBe true
            get(2).shouldBeNull()
            shouldThrow<SerializationException> { items() }
        }
    }

    "simple values" {
        raw("f4").run { type shouldBe CborRaw.Type.FALSE; bool() shouldBe false }
        raw("f5").run { type shouldBe CborRaw.Type.TRUE; bool() shouldBe true }
        raw("f6").run { type shouldBe CborRaw.Type.NULL; isNull shouldBe true; toString() shouldBe "null" }
        raw("f7").run { type shouldBe CborRaw.Type.UNDEFINED; isNull shouldBe false }
        raw("f0").run { type shouldBe CborRaw.Type.SIMPLE; toString() shouldBe "simple(16)" }
        raw("f8ff").run { type shouldBe CborRaw.Type.SIMPLE; toString() shouldBe "simple(255)" }
        shouldThrow<SerializationException> { raw("f6").bool() }
    }

    "floats" {
        raw("f93c00").run { type shouldBe CborRaw.Type.FLOAT; double() shouldBe 1.0 }
        raw("f93e00").double() shouldBe 1.5
        raw("f97bff").double() shouldBe 65504.0
        raw("f90001").double() shouldBe 5.960464477539063e-8 // smallest subnormal
        raw("f903ff").double() shouldBe 6.097555160522461e-5 // largest subnormal
        raw("f98000").double().let { it shouldBe 0.0; (1.0 / it) shouldBe Double.NEGATIVE_INFINITY }
        raw("f97c00").double() shouldBe Double.POSITIVE_INFINITY
        raw("f9fc00").double() shouldBe Double.NEGATIVE_INFINITY
        raw("f97e00").double().isNaN() shouldBe true
        raw("fa47c35000").double() shouldBe 100000.0
        raw("fa7f800000").double() shouldBe Double.POSITIVE_INFINITY
        raw("fb3ff199999999999a").double() shouldBe 1.1
        raw("fb7ff8000000000000").double().isNaN() shouldBe true
        shouldThrow<SerializationException> { raw("01").double() }
        raw("f97c00").toString() shouldBe "Infinity"
        raw("f97e00").toString() shouldBe "NaN"
    }

    "stacked tags" {
        raw("c1d81841a0").run {
            tags shouldBe listOf(1uL, 24uL)
            type shouldBe CborRaw.Type.BYTE_STRING
            bytes() shouldBe byteArrayOf(0xA0.toByte())
            untagged.tags.shouldBeEmpty()
            untagged.encoded shouldBe hex("41a0")
            encoded shouldBe hex("c1d81841a0")
            toString() shouldBe "1(24(h'a0'))"
            shouldThrow<SerializationException> { unwrapEmbedded() }
        }
        raw("db000000010000000001").tags shouldBe listOf(4294967296uL)
        raw("01").run { untagged shouldBe this; tags.shouldBeEmpty() }
    }

    "tags on map keys" {
        raw("a2c10102c2616103").run {
            val (key, value) = entries().first()
            key.tags shouldBe listOf(1uL)
            key.untagged.long() shouldBe 1L
            value.long() shouldBe 2L
            // tagged keys never match
            get(1).shouldBeNull()
            get("a").shouldBeNull()
            toString() shouldBe "{1(1): 2, 2(\"a\"): 3}"
        }
    }

    "a map with duplicate keys is rejected (RFC 8949 Section 5.6)" - {
        data(
            listOf(
                // {1: "a", 1: "b", 2: "c"}
                "the same integer twice" to "a3016161016162026163",
                // {1: "a", 1_0: "b"}
                "the same integer in preferred and non-preferred encoding" to "a201616118016162",
                // {"ka": 1, (_ "ka"): "b"}
                "the same text as one string and as chunks" to "a2626b61017f626b61ff6162",
                // {1: {1: 1, 1: 2}}
                "a duplicate key in a nested map" to "a101a201010102",
            ),
            nameFn = { it.first },
        ) test { (_, hex) ->
            shouldThrow<SerializationException> { raw(hex) }
        }
    }

    "a tagged and an untagged integer are distinct map keys" {
        // {1(1): "a", 1: "b"}
        raw("a2c1016161016162").entries().size shouldBe 2
    }

    "get by text label" {
        raw("a2617801617920").run {
            get("x")!!.long() shouldBe 1L
            get("y")!!.long() shouldBe -1L
            get("z").shouldBeNull()
            get(1).shouldBeNull()
        }
        shouldThrow<SerializationException> { raw("80")["x"] }
    }

    "unwrapEmbedded" {
        raw("d81843a10126").unwrapEmbedded().run {
            tags.shouldBeEmpty()
            get(1)!!.long() shouldBe -7L
        }
        shouldThrow<SerializationException> { raw("43a10126").unwrapEmbedded() }
        shouldThrow<SerializationException> { raw("d818a10126").unwrapEmbedded() }
        // content must be exactly one item
        shouldThrow<SerializationException> { raw("d8184401020304").unwrapEmbedded() }
    }

    "unwrapEmbeddedOrNull" - {
        "parses the content of a byte string tagged with 24" {
            raw("d81843a10126").unwrapEmbeddedOrNull().shouldNotBeNull()[1]!!.long() shouldBe -7L
        }

        data(
            "returns null for an item that is not embedded",
            listOf(
                "an untagged byte string" to "43a10126",
                "a map tagged with 24" to "d818a10126",
                "a byte string tagged with 256" to "d9010043a10126",
                "an untagged map" to "a10126",
            ),
            nameFn = { it.first },
        ) test { (_, hex) ->
            raw(hex).unwrapEmbeddedOrNull().shouldBeNull()
        }

        "throws for a byte string tagged with 24 whose content is malformed" {
            shouldThrow<SerializationException> { raw("d8184401020304").unwrapEmbeddedOrNull() }
        }
    }

    "tagged" - {
        // [1, [_ 2]]: an indefinite-length array, to show the item is copied unchanged
        val item = raw("82 01 9f02ff")
        val heads = listOf(
            0uL to "c0", 18uL to "d2", 23uL to "d7", 24uL to "d818", 98uL to "d862", 255uL to "d8ff",
            256uL to "d90100", 65535uL to "d9ffff", 65536uL to "da00010000",
            4294967296uL to "db0000000100000000", ULong.MAX_VALUE to "dbffffffffffffffff",
        )

        data("tags", heads, nameFn = { (tag, head) -> "$tag as $head" }) test { (tag, head) ->
            item.tagged(tag).encoded shouldBe hex(head) + item.encoded
        }

        "on an item that is already tagged" - {
            "adds the new tag outermost" {
                raw("c1 00").tagged(18u).tags shouldBe listOf(18uL, 1uL)
            }

            "adds a tag the item already carries once more" {
                raw("d2 80").tagged(18u).encoded shouldBe hex("d2 d2 80")
            }
        }

        "fails beyond the nesting limit, which counts tags" {
            shouldThrow<SerializationException> { CborRaw.deserialize(ByteArray(256) { 0xC1.toByte() } + 0x00).tagged(1u) }
        }

        property("puts the tag before the item's tags", Arb.cborDataItem(), iterations = 256,
            nameFn = { index, bytes -> "$index: ${bytes.toHexString().take(40)}" }) test { bytes ->
            val raw = CborRaw.deserialize(bytes)
            raw.tagged(18u).tags shouldBe listOf(18uL) + raw.tags
        }

        property("keeps the untagged item unchanged", Arb.cborDataItem(), iterations = 256,
            nameFn = { index, bytes -> "$index: ${bytes.toHexString().take(40)}" }) test { bytes ->
            val raw = CborRaw.deserialize(bytes)
            raw.tagged(18u).untagged shouldBe raw.untagged
        }
    }

    "embedded" - {
        val cases = listOf(
            // {1: -7}
            Triple("a map", "a10126", "d818 43 a10126"),
            // h'000102…17', a byte string of 24 bytes: with its head, the content is 26 bytes, so the outer head takes two
            Triple("an item of 26 bytes", "58 18 000102030405060708090a0b0c0d0e0f1011121314151617",
                "d818 581a 5818000102030405060708090a0b0c0d0e0f1011121314151617"),
            // 18([_ 2]): tags and indefinite lengths are part of the embedded bytes
            Triple("a tagged indefinite-length array", "d2 9f02ff", "d818 44 d29f02ff"),
        )

        data("items", cases, nameFn = { it.first }) test { (_, item, expected) ->
            raw(item).embedded().encoded shouldBe hex(expected)
        }

        property("is reversed by unwrapEmbedded", Arb.cborDataItem(), iterations = 256,
            nameFn = { index, bytes -> "$index: ${bytes.toHexString().take(40)}" }) test { bytes ->
            val raw = CborRaw.deserialize(bytes)
            raw.embedded().unwrapEmbedded() shouldBe raw
        }
    }

    "non-shortest encodings are retained byte-exact" {
        listOf("1801", "190001", "1a00000001", "1b0000000000000001").forEach {
            raw(it).run {
                long() shouldBe 1L
                encoded shouldBe hex(it)
                this shouldNotBe raw("01")
            }
        }
        raw("5800").bytes() shouldBe byteArrayOf()
        raw("98020102").run { items().size shouldBe 2; encoded shouldBe hex("98020102") }
        raw("d8018101").tags shouldBe listOf(1uL)
        raw("fb3ff0000000000000").double() shouldBe 1.0
        val nested = raw("821801190100")
        nested.items()[1].encoded shouldBe hex("190100")
    }

    "equality is encoding equality" {
        raw("a10126") shouldBe raw("a10126")
        raw("a10126").hashCode() shouldBe raw("a10126").hashCode()
        raw("a10126") shouldNotBe raw("a1013806") // -7 in non-preferred encoding
        raw("a1013806")[1]!!.long() shouldBe -7L
        raw("82a10126f6").items()[0] shouldBe raw("a10126")
    }

    "encoded is a defensive copy" {
        val input = hex("43010203")
        val item = CborRaw.deserialize(input)
        input[1] = 9
        item.bytes() shouldBe byteArrayOf(1, 2, 3)
        item.encoded[1] = 9
        item.encoded shouldBe hex("43010203")
    }

    data(
        "rejects malformed input",
        listOf(
            "empty input" to "",
            "break byte" to "ff",
            "break inside array" to "82ff01",
            "reserved additional info 28" to "1c",
            "reserved additional info 29" to "3d",
            "reserved additional info 30" to "fe",
            "two-byte simple value below 32" to "f818",
            "two-byte simple value 31" to "f81f",
            "trailing bytes" to "0100",
            "trailing bytes after map" to "a0a0",
            "truncated head" to "19 01",
            "truncated array" to "830102",
            "truncated map" to "a201",
            "string length larger than input" to "43 0102",
            "huge string length" to "5b ffffffffffffffff 00",
            "huge array count" to "9b 7fffffffffffffff 00",
            "huge map count" to "ba ffffffff 00",
            "tag without content" to "c1",
            "invalid UTF-8" to "62 c328",
            "overlong UTF-8" to "62 c080",
            "UTF-8 surrogate" to "63 eda080",
            "UTF-8 beyond U+10FFFF" to "64 f4900000",
            "truncated UTF-8" to "61 e2",
        ),
        nameFn = { it.first },
    ) test { (_, input) ->
        shouldThrow<SerializationException> { CborRaw.deserialize(hex(input)) }
    }

    data(
        "an indefinite-length item",
        listOf(
            IndefiniteCase("byte string (_ h'00')", "5f4100ff", "4100", "(_ h'00')", byteArrayOf(0)) { bytes() },
            IndefiniteCase("text string (_ \"a\")", "7f6161ff", "6161", "(_ \"a\")", "a") { text() },
            IndefiniteCase("array [_ 1]", "9f01ff", "8101", "[_ 1]", listOf(1L)) { items().map { it.long() } },
            IndefiniteCase("map {_ 1: 2}", "bf0102ff", "a10102", "{_ 1: 2}", listOf(1L to 2L)) {
                entries().map { (key, value) -> key.long() to value.long() }
            },
            IndefiniteCase(
                "byte string in two chunks (RFC 8949 Appendix A)",
                "5f42010243030405ff", "450102030405", "(_ h'0102', h'030405')", byteArrayOf(1, 2, 3, 4, 5),
            ) { bytes() },
            IndefiniteCase(
                "text string in two chunks (RFC 8949 Appendix A)",
                "7f657374726561646d696e67ff", "6973747265616d696e67", "(_ \"strea\", \"ming\")", "streaming",
            ) { text() },
            IndefiniteCase(
                "text string with multi-byte code points in separate chunks",
                "7f62c3a46461e282acff", "66c3a461e282ac", "(_ \"ä\", \"a€\")", "äa€",
            ) { text() },
            IndefiniteCase("byte string without chunks", "5fff", "40", "(_ )", byteArrayOf()) { bytes() },
            IndefiniteCase("byte string with an empty chunk", "5f40ff", "40", "(_ h'')", byteArrayOf()) { bytes() },
            IndefiniteCase("text string without chunks", "7fff", "60", "(_ )", "") { text() },
            IndefiniteCase("empty array", "9fff", "80", "[_ ]", emptyList<Long>()) { items().map { it.long() } },
            IndefiniteCase("empty map", "bfff", "a0", "{_ }", emptyList<Any>()) { entries() },
            IndefiniteCase(
                "array with nested arrays (RFC 8949 Appendix A)",
                "9f018202039f0405ffff", "8301820203820405", "[_ 1, [2, 3], [_ 4, 5]]",
                listOf(1L, listOf(2L, 3L), listOf(4L, 5L)),
            ) { items().map { if (it.type == CborRaw.Type.ARRAY) it.items().map { item -> item.long() } else it.long() } },
            IndefiniteCase(
                "map with an indefinite-length value (RFC 8949 Appendix A)",
                "bf61610161629f0203ffff", "a26161016162820203", "{_ \"a\": 1, \"b\": [_ 2, 3]}", listOf(2L, 3L),
            ) { get("b")!!.items().map { it.long() } },
            IndefiniteCase(
                "map looked up by integer label",
                "bf0102036178ff", "a20102036178", "{_ 1: 2, 3: \"x\"}", "x",
            ) { get(3)!!.text() },
            IndefiniteCase(
                "chunked embedded data item 24((_ h'8201', h'02'))",
                "d8185f4282014102ff", "d81843820102", "24((_ h'8201', h'02'))", listOf(1L, 2L),
            ) { unwrapEmbedded().items().map { it.long() } },
        ),
        nameFn = { "${it.name} (${it.hex})" },
    ) - { case ->
        "parses and keeps its exact bytes" {
            raw(case.hex).encoded shouldBe hex(case.hex)
        }

        "returns its value through the accessors" {
            raw(case.hex).(case.value)() shouldBe case.expected
        }

        "returns the same value as its definite-length form" {
            raw(case.definite).(case.value)() shouldBe case.expected
        }

        "is not equal to its definite-length form" {
            raw(case.hex) shouldNotBe raw(case.definite)
        }

        "is shown with an underscore in diagnostic notation" {
            raw(case.hex).toString() shouldBe case.diagnostic
        }

        "keeps its exact bytes as an item of a definite-length array" {
            raw("82" + case.hex + "f6").items()[0].encoded shouldBe hex(case.hex)
        }
    }

    data(
        "rejects malformed indefinite-length input",
        listOf(
            "missing break byte of a byte string" to "5f 4100",
            "missing break byte of a text string" to "7f 6161",
            "missing break byte of an array" to "9f 01",
            "missing break byte of a map" to "bf 0102",
            "missing break byte of a nested array" to "9f 9f01ff",
            "stray break byte in a definite-length array" to "82 01ff",
            "stray break byte in place of a definite-length map value" to "a1 01ff",
            "stray break byte after a complete item" to "9f01ff ff",
            "stray break byte in a tag" to "c1 ff",
            "odd number of items in a map" to "bf 01 ff",
            "odd number of items in a map with an entry" to "bf 0102 03 ff",
            "text chunk in a byte string" to "5f 6161 ff",
            "byte chunk in a text string" to "7f 4161 ff",
            "integer chunk in a byte string" to "5f 01 ff",
            "array chunk in a byte string" to "5f 8100 ff",
            "tagged chunk in a byte string" to "5f c14100 ff",
            "tagged chunk in a text string" to "7f c16161 ff",
            "nested indefinite-length chunk in a byte string" to "5f 5f4100ff ff",
            "nested indefinite-length chunk in a text string" to "7f 7f6161ff ff",
            "text chunk splitting a two-byte code point" to "7f 61c3 61a4 ff",
            "text chunk splitting a four-byte code point" to "7f 62f09f 629880 ff",
            "invalid UTF-8 in a text chunk" to "7f 6161 62c328 ff",
            "chunk longer than the remaining input" to "5f 4300 ff",
            "indefinite length on an unsigned integer" to "1f",
            "indefinite length on a negative integer" to "3f",
            "indefinite length on a tag" to "df 01",
        ),
        nameFn = { it.first },
    ) test { (_, input) ->
        shouldThrow<SerializationException> { CborRaw.deserialize(hex(input)) }
    }

    "nesting depth limit" {
        CborRaw.deserialize(ByteArray(256) { 0x81.toByte() } + 0x00).shouldNotBeNull()
        shouldThrow<SerializationException> { CborRaw.deserialize(ByteArray(257) { 0x81.toByte() } + 0x00) }
        // tags count towards the depth, too
        shouldThrow<SerializationException> { CborRaw.deserialize(ByteArray(257) { 0xC1.toByte() } + 0x00) }
        CborRaw.deserialize(ByteArray(256) { 0xC1.toByte() } + 0x00).tags.size shouldBe 256
    }

    "nesting depth limit counts indefinite-length arrays like definite-length ones" - {
        fun nested(depth: Int) = ByteArray(depth) { 0x9F.toByte() } + 0x00 + ByteArray(depth) { 0xFF.toByte() }

        "256 levels parse" {
            CborRaw.deserialize(nested(256)).encoded shouldBe nested(256)
        }

        "257 levels are rejected" {
            shouldThrow<SerializationException> { CborRaw.deserialize(nested(257)) }
        }
    }

    "decodeAs" {
        raw("a10126").decodeAs(TestCoseHeader.serializer()) shouldBe TestCoseHeader(algorithm = CoseAlgorithm.Signature.ES256)
        raw("c1182a").decodeAs(Int.serializer()) shouldBe 42
        raw("63616263").decodeAs(String.serializer()) shouldBe "abc"
        val payload = DataClass("hello")
        CborRaw.deserialize(coseCompliantSerializer.encodeToByteArray(payload)).decodeAs(DataClass.serializer()) shouldBe payload
        shouldThrow<SerializationException> { raw("01").decodeAs(String.serializer()) }
    }

    "ByteStringSerializer round trip" {
        // {1: 1 (non-preferred), 1(2): null}
        val content = raw("a2011801c102f6")
        val holder = RawHolder("x", content)
        val encoded = coseCompliantSerializer.encodeToByteArray(holder)
        val decoded = coseCompliantSerializer.decodeFromByteArray<RawHolder>(encoded)
        decoded shouldBe holder
        decoded.content.encoded shouldBe content.encoded
        // carried verbatim as a byte string
        CborRaw.deserialize(encoded)["content"]!!.bytes() shouldBe content.encoded
        coseCompliantSerializer.encodeToByteArray(decoded) shouldBe encoded

        // tags of the content are retained
        val tagged = RawHolder("y", raw("d81843a10126"))
        coseCompliantSerializer.decodeFromByteArray<RawHolder>(coseCompliantSerializer.encodeToByteArray(tagged))
            .content.tags shouldBe listOf(24uL)
    }

    "toString uses diagnostic notation" {
        raw("a2012661788443010203f93e00f5f6").toString() shouldBe "{1: -7, \"x\": [h'010203', 1.5, true, null]}"
        raw("6322615c").toString() shouldBe "\"\\\"a\\\\\""
        raw("f93c00").toString() shouldBe "1.0"
        raw("d81843a10126").toString() shouldBe "24(h'a10126')"
    }
}
