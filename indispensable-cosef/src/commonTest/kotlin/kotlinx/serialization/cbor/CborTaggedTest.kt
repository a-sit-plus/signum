/*
 * Copyright 2017-2023 JetBrains s.r.o. Use of this source code is governed by the Apache 2.0 license.
 * Adapted from kotlinx.serialization v1.13.0 (formats/cbor/commonTest) for Signum.
 */

@file:OptIn(ExperimentalUnsignedTypes::class)

package kotlinx.serialization.cbor

import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import kotlinx.serialization.*
import kotlinx.serialization.cbor.CborTaggedTestScope.ClassAsTagged
import kotlinx.serialization.cbor.CborTaggedTestScope.NestedTagged
import kotlinx.serialization.cbor.CborTaggedTestScope.reference
import kotlinx.serialization.cbor.CborTaggedTestScope.referenceHexString
import kotlinx.serialization.cbor.CborTaggedTestScope.referenceHexStringDefLen
import kotlinx.serialization.cbor.CborTaggedTestScope.noKeyTags
import kotlinx.serialization.cbor.CborTaggedTestScope.noValueTags
import kotlinx.serialization.cbor.CborTaggedTestScope.noTags
import kotlin.test.*


@Serializable
data class DataWithTags(
    @ValueTags(12uL)
    val a: ULong,

    @KeyTags(34uL)
    val b: Int,

    @KeyTags(56uL)
    @ValueTags(78uL)
    @ByteString val c: ByteArray,

    @ValueTags(90uL, 12uL)
    val d: String
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as DataWithTags

        if (a != other.a) return false
        if (b != other.b) return false
        if (!c.contentEquals(other.c)) return false
        return d == other.d
    }

    override fun hashCode(): Int {
        var result = a.hashCode()
        result = 31 * result + b
        result = 31 * result + c.contentHashCode()
        result = 31 * result + d.hashCode()
        return result
    }
}

// Nested in upstream's test class; kept in a holder to avoid clashes with other files of this package.
// Upstream's `private` modifiers on the vals are dropped so the test bodies can import them.
private object CborTaggedTestScope {

    val reference = DataWithTags(
        a = 0xFFFFFFFuL,
        b = -1,
        c = byteArrayOf(0xCA.toByte(), 0xFE.toByte()),
        d = "Hello World"
    )

    /*
     * BF                                 # map(*)
     *    61                              # text(1)
     *       61                           # "a"
     *    CC                              # tag(12)
     *       1A 0FFFFFFF                  # unsigned(268435455)
     *    D8 22                           # tag(34)
     *       61                           # text(1)
     *          62                        # "b"
     *    20                              # negative(0)
     *    D8 38                           # tag(56)
     *       61                           # text(1)
     *          63                        # "c"
     *    D8 4E                           # tag(78)
     *       42                           # bytes(2)
     *          CAFE                      # "\xCA\xFE"
     *    61                              # text(1)
     *       64                           # "d"
     *    D8 5A                           # tag(90)
     *       CC                           # tag(12)
     *          6B                        # text(11)
     *             48656C6C6F20576F726C64 # "Hello World"
     *    FF                              # primitive(*)
     */
    val referenceHexString =
        "bf6161cc1a0fffffffd822616220d8386163d84e42cafe6164d85acc6b48656c6c6f20576f726c64ff"

    /*
     * A4                                 # map(4)
     *    61                              # text(1)
     *       61                           # "a"
     *    CC                              # tag(12)
     *       1A 0FFFFFFF                  # unsigned(268435455)
     *    D8 22                           # tag(34)
     *       61                           # text(1)
     *          62                        # "b"
     *    20                              # negative(0)
     *    D8 38                           # tag(56)
     *       61                           # text(1)
     *          63                        # "c"
     *    D8 4E                           # tag(78)
     *       42                           # bytes(2)
     *          CAFE                      # "\xCA\xFE"
     *    61                              # text(1)
     *       64                           # "d"
     *    D8 5A                           # tag(90)
     *       CC                           # tag(12)
     *          6B                        # text(11)
     *             48656C6C6F20576F726C64 # "Hello World"
     */
    val referenceHexStringDefLen =
        "a46161cc1a0fffffffd822616220d8386163d84e42cafe6164d85acc6b48656c6c6f20576f726c64"

    /*
     * BF                                 # map(*)
     *    61                              # text(1)
     *       61                           # "a"
     *    CC                              # tag(12)
     *       1A 0FFFFFFF                  # unsigned(268435455)
     *    61                              # text(1)
     *       62                           # "b"
     *    20                              # negative(0)
     *    61                              # text(1)
     *       63                           # "c"
     *    D8 4E                           # tag(78)
     *       42                           # bytes(2)
     *          CAFE                      # "\xCA\xFE"
     *    61                              # text(1)
     *       64                           # "d"
     *    D8 5A                           # tag(90)
     *       CC                           # tag(12)
     *          6B                        # text(11)
     *             48656C6C6F20576F726C64 # "Hello World"
     *    FF                              # primitive(*)
     */
    val noKeyTags = "bf6161cc1a0fffffff6162206163d84e42cafe6164d85acc6b48656c6c6f20576f726c64ff"

    /*
     * A4                                 # map(4)
     *    61                              # text(1)
     *       61                           # "a"
     *    CC                              # tag(12)
     *       1A 0FFFFFFF                  # unsigned(268435455)
     *    61                              # text(1)
     *       62                           # "b"
     *    20                              # negative(0)
     *    61                              # text(1)
     *       63                           # "c"
     *    D8 4E                           # tag(78)
     *       42                           # bytes(2)
     *          CAFE                      # "\xCA\xFE"
     *    61                              # text(1)
     *       64                           # "d"
     *    D8 5A                           # tag(90)
     *       CC                           # tag(12)
     *          6B                        # text(11)
     *             48656C6C6F20576F726C64 # "Hello World"
     *
     *
     */
    val noKeyTagsDefLen = "a46161cc1a0fffffff6162206163d84e42cafe6164d85acc6b48656c6c6f20576f726c64"

    /*
     * BF                           # map(*)
     *    61                        # text(1)
     *       61                     # "a"
     *    1A 0FFFFFFF               # unsigned(268435455)
     *    D8 22                     # tag(34)
     *       61                     # text(1)
     *          62                  # "b"
     *    20                        # negative(0)
     *    D8 38                     # tag(56)
     *       61                     # text(1)
     *          63                  # "c"
     *    42                        # bytes(2)
     *       CAFE                   # "\xCA\xFE"
     *    61                        # text(1)
     *       64                     # "d"
     *    6B                        # text(11)
     *       48656C6C6F20576F726C64 # "Hello World"
     *    FF                        # primitive(*)
     */
    val noValueTags = "bf61611a0fffffffd822616220d838616342cafe61646b48656c6c6f20576f726c64ff"

    /*
     * BF                           # map(*)
     *    61                        # text(1)
     *       61                     # "a"
     *    1A 0FFFFFFF               # unsigned(268435455)
     *    61                        # text(1)
     *       62                     # "b"
     *    20                        # negative(0)
     *    61                        # text(1)
     *       63                     # "c"
     *    42                        # bytes(2)
     *       CAFE                   # "\xCA\xFE"
     *    61                        # text(1)
     *       64                     # "d"
     *    6B                        # text(11)
     *       48656C6C6F20576F726C64 # "Hello World"
     *    FF                        # primitive(*)
     *
     */
    val noTags = "bf61611a0fffffff616220616342cafe61646b48656c6c6f20576f726c64ff"

    /*
     * A4                           # map(4)
     *    61                        # text(1)
     *       61                     # "a"
     *    1A 0FFFFFFF               # unsigned(268435455)
     *    61                        # text(1)
     *       62                     # "b"
     *    20                        # negative(0)
     *    61                        # text(1)
     *       63                     # "c"
     *    42                        # bytes(2)
     *       CAFE                   # "\xCA\xFE"
     *    61                        # text(1)
     *       64                     # "d"
     *    6B                        # text(11)
     *       48656C6C6F20576F726C64 # "Hello World"
     *
     */
    val noTagsDefLen = "a461611a0fffffff616220616342cafe61646b48656c6c6f20576f726c64"

    @ObjectTags(1337uL)
    @Serializable
    data class ClassAsTagged(
        @SerialName("alg")
        val alg: Int,
    )

    @Serializable
    data class NestedTagged(
        @SerialName("alg")
        val alg: Int,
        @ValueTags(19u)
        val ints: IntArray,

        @ValueTags(42u)
        val objTagged: ClassAsTagged,
        @ValueTags(911u)
        val objTaggedArray: List<ClassAsTagged>
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is NestedTagged) return false

            if (alg != other.alg) return false
            if (!ints.contentEquals(other.ints)) return false
            if (objTagged != other.objTagged) return false
            if (objTaggedArray != other.objTaggedArray) return false

            return true
        }

        override fun hashCode(): Int {
            var result = alg
            result = 31 * result + ints.contentHashCode()
            result = 31 * result + objTagged.hashCode()
            result = 31 * result + objTaggedArray.hashCode()
            return result
        }
    }
}

val CborTaggedTest by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {

    test("writeReadVerifyTaggedClass") {
        // dropped: encoding with useDefiniteLengthEncoding = false (configuration switch)
        assertEquals(
            referenceHexStringDefLen,
            format.encodeToHexString(DataWithTags.serializer(), reference)
        )
        assertEquals(reference, format.decodeFromHexString(DataWithTags.serializer(), referenceHexString))
        assertEquals(
            reference,
            format.decodeFromHexString(DataWithTags.serializer(), referenceHexStringDefLen)
        )
    }

    test("writeReadUntaggedKeys") {
        // dropped: encoding with encodeKeyTags = false, indefinite and definite length (configuration switch)
        // dropped: decoding noKeyTags, noKeyTagsDefLen, referenceHexString with verifyKeyTags = false (configuration switch)

        assertFailsWith(SerializationException::class) {
            format.decodeFromHexString(
                DataWithTags.serializer(),
                noKeyTags
            )
        }

        // dropped: failing to decode noValueTags with verifyKeyTags = false (configuration switch; all-on case is in writeReadUntaggedValues)
    }

    test("writeReadUntaggedValues") {
        // dropped: encoding with encodeValueTags = false (configuration switch)
        // dropped: decoding noValueTags, referenceHexString with verifyValueTags = false (configuration switch)

        assertFailsWith(SerializationException::class) {
            format.decodeFromHexString(
                DataWithTags.serializer(),
                noValueTags
            )
        }

        // dropped: failing to decode noKeyTags with verifyValueTags = false (configuration switch; all-on case is in writeReadUntaggedKeys)

    }

    test("writeReadUntaggedEverything") {
        // dropped: encoding with encodeKeyTags = false and encodeValueTags = false (configuration switch)

        // dropped: decoding noTags, noTagsDefLen, noKeyTags, noValueTags, referenceHexString with verifyKeyTags = false and verifyValueTags = false (configuration switch)

        assertFailsWith(SerializationException::class) {
            format.decodeFromHexString(
                DataWithTags.serializer(),
                noTags
            )
        }

    }

    test("wrongTags") {
        val wrongTag55ForPropertyC = "A46161CC1A0FFFFFFFD822616220D8376163D84E42CAFE6164D85ACC6B48656C6C6F20576F726C64"
        // upstream iterates over two all-on configurations (indefinite and definite length); only our configuration remains
        assertContains(
            assertFailsWith(
                SerializationException::class,
                message = "CBOR tags [55] do not match declared tags [56]"
            ) {
                format.decodeFromHexString(
                    DataWithTags.serializer(),
                    wrongTag55ForPropertyC
                )
            }.message ?: "", "CBOR tags [55] do not match expected tags [56]"
        )
        // dropped: decoding wrongTag55ForPropertyC succeeds with verifyKeyTags = false (configuration switch)
    }


    test("objectTags") {
        /**
         * D9 0539         # tag(1337)
         *    BF           # map(*)
         *       63        # text(3)
         *          616C67 # "alg"
         *       13        # unsigned(19)
         *       FF        # primitive(*)
         */
        val referenceHexString = "d90539bf63616c6713ff"
        val untaggedHexString = "bf63616c6713ff" //no ObjectTags
        val reference = ClassAsTagged(19)

        // upstream's literal referenceHexString is indefinite-length; ours encodes definite length
        assertEquals(
            underlyingCbor.encodeToHexString(ClassAsTagged.serializer(), reference),
            format.encodeToHexString(ClassAsTagged.serializer(), reference)
        )
        assertEquals(reference, format.decodeFromHexString(ClassAsTagged.serializer(), referenceHexString))

        // dropped: decoding referenceHexString with verifyObjectTags = false (configuration switch)

        // dropped: encoding with encodeObjectTags = false (configuration switch)


        // dropped: decoding untaggedHexString with verifyObjectTags = false (configuration switch)

        assertContains(
            assertFailsWith(SerializationException::class) {
                format.decodeFromHexString(ClassAsTagged.serializer(), untaggedHexString)
            }.message ?: "", "do not match expected tags"
        )

        /**
         * 81                 # array(1)
         *    D9 0539         # tag(1337)
         *       A1           # map(1)
         *          63        # text(3)
         *             616C67 # "alg"
         *          13        # unsigned(19)
         */
        val listOfObjectTagged = listOf(reference)
        assertEquals("81d90539a163616c6713", format.encodeToHexString(listOfObjectTagged))


    }


    test("nestedObjectTags") {
        /**
         * BF                                 # map(*)
         *    63                              # text(3)
         *       616C67                       # "alg"
         *    0D                              # unsigned(13)
         *    64                              # text(4)
         *       696E7473                     # "ints"
         *    D3                              # tag(19)
         *       9F                           # array(*)
         *          18 1A                     # unsigned(26)
         *          18 18                     # unsigned(24)
         *          FF                        # primitive(*)
         *    69                              # text(9)
         *       6F626A546167676564           # "objTagged"
         *    D8 2A                           # tag(42)
         *       D9 0539                      # tag(1337)
         *          BF                        # map(*)
         *             63                     # text(3)
         *                616C67              # "alg"
         *             13                     # unsigned(19)
         *             FF                     # primitive(*)
         *    6E                              # text(14)
         *       6F626A5461676765644172726179 # "objTaggedArray"
         *    D8 2A                           # tag(42)
         *       9F                           # array(*)
         *          D9 0539                   # tag(1337)
         *             BF                     # map(*)
         *                63                  # text(3)
         *                   616C67           # "alg"
         *                19 03E8             # unsigned(1000)
         *                FF                  # primitive(*)
         *          FF                        # primitive(*)
         *    FF                              # primitive(*)
         */
        val referenceHexString =
            "bf63616c670d64696e7473d39f181a1818ff696f626a546167676564d82ad90539bf63616c6713ff6e6f626a5461676765644172726179d9038f9fd90539bf63616c671903e8ffffff"
        val referenceHexStringWithBogusTag =
            "bf63616c670d64696e7473d3d49f181a1818ff696f626a546167676564d82ad90539bf63616c6713ff6e6f626a5461676765644172726179d9038f9fd90539bf63616c671903e8ffffff"
        val referenceHexStringWithMissingTag =
            "bf63616c670d64696e74739f181a1818ff696f626a546167676564d82ad90539bf63616c6713ff6e6f626a5461676765644172726179d9038f9fd90539bf63616c671903e8ffffff"

        val superfluousTagged =
            "bf63616c670d64696e7473d39f181a1818ff696f626a546167676564d82ad90540d90539bf63616c6713ff6e6f626a5461676765644172726179d9038f9fd90539bf63616c671903e8ffffff"
        val superfluousWrongTaggedTagged =
            "bf63616c670d64696e7473d39f181a1818ff696f626a546167676564d82bd82ad90540d90539bf63616c6713ff6e6f626a5461676765644172726179d9038f9fd90539bf63616c671903e8ffffff"
        val untaggedHexString =
            "bf63616c670d64696e7473d39f181a1818ff696f626a546167676564d82abf63616c6713ff6e6f626a5461676765644172726179d9038f9fbf63616c671903e8ffffff" //no ObjectTags
        val reference = NestedTagged(
            alg = 13,
            ints = intArrayOf(26, 24),
            objTagged = ClassAsTagged(19),
            objTaggedArray = listOf((ClassAsTagged(1000)))
        )
        // upstream's literal referenceHexString is indefinite-length; ours encodes definite length
        assertEquals(
            underlyingCbor.encodeToHexString(NestedTagged.serializer(), reference),
            format.encodeToHexString(NestedTagged.serializer(), reference)
        )
        assertEquals(reference, format.decodeFromHexString(NestedTagged.serializer(), referenceHexString))

        assertEquals(
            "More tags found than the 1 tags specified",
            assertFailsWith(SerializationException::class, message = "More tags found than the 1 tags specified") {
                format.decodeFromHexString(NestedTagged.serializer(), referenceHexStringWithBogusTag)
            }.message
        )

        assertEquals(
            "CBOR tags null do not match expected tags [19]",
            assertFailsWith(SerializationException::class, message = "CBOR tags null do not match expected tags [19]") {
                format.decodeFromHexString(NestedTagged.serializer(), referenceHexStringWithMissingTag)
            }.message
        )


        // dropped: decoding referenceHexString and superfluousTagged with verifyObjectTags = false (configuration switch)

        // dropped: encoding with encodeObjectTags = false (configuration switch)


        // dropped: decoding untaggedHexString with verifyObjectTags = false (configuration switch)

        assertContains(
            assertFailsWith(SerializationException::class) {
                format.decodeFromHexString(NestedTagged.serializer(), untaggedHexString)
            }.message ?: "", "do not match expected tags"
        )

        // dropped: failing to decode superfluousWrongTaggedTagged with verifyObjectTags = false (configuration switch)


    }

    // See https://www.rfc-editor.org/rfc/rfc8949.html#name-self-described-cbor
    test("testSelfDescribedCborParsing") {
        val selfDescribedCborTag = "d9d9f7"
        @Serializable
        data class Datum(val l: String, val v: Int)

        val original = Datum("Kotlin", 2)
        val serialized = selfDescribedCborTag + format.encodeToHexString(original)
        val deserialized = format.decodeFromHexString<Datum>(serialized)
        assertEquals(original, deserialized)
    }

}
