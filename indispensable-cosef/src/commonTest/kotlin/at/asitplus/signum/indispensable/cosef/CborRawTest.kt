package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.legacy.CoseHeader
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.matthewnelson.encoding.base16.Base16
import io.matthewnelson.encoding.core.Decoder.Companion.decodeToByteArray
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray

private fun hex(s: String) = s.replace(" ", "").uppercase().decodeToByteArray(Base16())
private fun raw(s: String) = CborRaw.deserialize(hex(s))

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

    "duplicate keys are preserved in order" {
        raw("a3016161016162026163").run {
            entries().map { (k, v) -> k.long() to v.text() } shouldBe listOf(1L to "a", 1L to "b", 2L to "c")
            get(1)!!.text() shouldBe "a"
            get(2)!!.text() shouldBe "c"
        }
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

    "rejects malformed input" - {
        mapOf(
            "empty input" to "",
            "indefinite byte string" to "5f4100ff",
            "indefinite text string" to "7f6161ff",
            "indefinite array" to "9f01ff",
            "indefinite map" to "bf0102ff",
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
        ).forEach { (name, input) ->
            name { shouldThrow<SerializationException> { CborRaw.deserialize(hex(input)) } }
        }
    }

    "nesting depth limit" {
        CborRaw.deserialize(ByteArray(256) { 0x81.toByte() } + 0x00).shouldNotBeNull()
        shouldThrow<SerializationException> { CborRaw.deserialize(ByteArray(257) { 0x81.toByte() } + 0x00) }
        // tags count towards the depth, too
        shouldThrow<SerializationException> { CborRaw.deserialize(ByteArray(257) { 0xC1.toByte() } + 0x00) }
        CborRaw.deserialize(ByteArray(256) { 0xC1.toByte() } + 0x00).tags.size shouldBe 256
    }

    "decodeAs" {
        raw("a10126").decodeAs(CoseHeader.serializer()) shouldBe CoseHeader(algorithm = CoseAlgorithm.Signature.ES256)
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
