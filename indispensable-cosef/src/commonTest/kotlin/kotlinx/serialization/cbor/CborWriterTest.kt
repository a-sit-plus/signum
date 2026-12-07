/*
 * Copyright 2017-2019 JetBrains s.r.o. Use of this source code is governed by the Apache 2.0 license.
 * Adapted from kotlinx.serialization v1.13.0 (formats/cbor/commonTest) for Signum.
 */

package kotlinx.serialization.cbor

import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import kotlinx.serialization.*
import kotlin.test.*


val CbrWriterTest by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    test("writeSimpleClass") {
        assertEquals(underlyingCbor.encodeToHexString(Simple.serializer(), Simple("str")), format.encodeToHexString(Simple.serializer(), Simple("str")))
    }

    test("writeComplicatedClass") {
        val test = TypesUmbrella(
            "Hello, world!",
            42,
            null,
            listOf("a", "b"),
            mapOf(1 to true, 2 to false),
            Simple("lol"),
            listOf(Simple("kek")),
            HexConverter.parseHexBinary("cafe"),
            HexConverter.parseHexBinary("cafe")
        )
        assertEquals(
            underlyingCbor.encodeToHexString(TypesUmbrella.serializer(), test),
            format.encodeToHexString(TypesUmbrella.serializer(), test)
        )
    }

    test("writeComplicatedClassDefLen") {
        val test = TypesUmbrella(
            "Hello, world!",
            42,
            null,
            listOf("a", "b"),
            mapOf(1 to true, 2 to false),
            Simple("lol"),
            listOf(Simple("kek")),
            HexConverter.parseHexBinary("cafe"),
            HexConverter.parseHexBinary("cafe")
        )
        assertEquals(
            underlyingCbor.encodeToHexString(TypesUmbrella.serializer(), test),
            format.encodeToHexString(TypesUmbrella.serializer(), test)
        )
    }

    test("writeManyNumbers") {
        val test = NumberTypesUmbrella(
            100500,
            Long.MAX_VALUE,
            42.0f,
            1235621356215.0,
            true,
            'a'
        )
        assertEquals(
            underlyingCbor.encodeToHexString(NumberTypesUmbrella.serializer(), test),
            format.encodeToHexString(NumberTypesUmbrella.serializer(), test)
        )
    }

    test("testWriteByteStringWhenNullable") {
        /* BF                         # map(*)
         *    6A                      # text(10)
         *       62797465537472696E67 # "byteString"
         *    44                      # bytes(4)
         *       01020304             # "\x01\x02\x03\x04"
         *    FF                      # primitive(*)
         */
        assertEquals(
            expected = underlyingCbor.encodeToHexString(
                serializer = NullableByteString.serializer(),
                value = NullableByteString(byteString = byteArrayOf(1, 2, 3, 4))
            ),
            actual = format.encodeToHexString(
                serializer = NullableByteString.serializer(),
                value = NullableByteString(byteString = byteArrayOf(1, 2, 3, 4))
            )
        )

        /* BF                         # map(*)
         *    6A                      # text(10)
         *       62797465537472696E67 # "byteString"
         *    40                      # bytes(0)
         *                            # ""
         *    FF                      # primitive(*)
         */
        assertEquals(
            expected = underlyingCbor.encodeToHexString(
                serializer = NullableByteString.serializer(),
                value = NullableByteString(byteString = byteArrayOf())
            ),
            actual = format.encodeToHexString(
                serializer = NullableByteString.serializer(),
                value = NullableByteString(byteString = byteArrayOf())
            )
        )
    }

    test("testWriteNullForNullableByteString") {
        /* BF                         # map(*)
         *    6A                      # text(10)
         *       62797465537472696E67 # "byteString"
         *    F6                      # primitive(22)
         *    FF                      # primitive(*)
         */
        assertEquals(
            expected = underlyingCbor.encodeToHexString(
                serializer = NullableByteString.serializer(),
                value = NullableByteString(byteString = null)
            ),
            actual = format.encodeToHexString(
                serializer = NullableByteString.serializer(),
                value = NullableByteString(byteString = null)
            )
        )
    }

    test("testOmitNullForNullableByteString") {
        /* BF                         # map(*)
         *    FF                      # primitive(*)
         */
        assertEquals(
            expected = underlyingCbor.encodeToHexString(
                serializer = NullableByteStringDefaultNull.serializer(),
                value = NullableByteStringDefaultNull(byteString = null)
            ),
            actual = format.encodeToHexString(
                serializer = NullableByteStringDefaultNull.serializer(),
                value = NullableByteStringDefaultNull(byteString = null)
            )
        )
    }

    test("testOmitNullDefLenForNullableByteString") {
        /* A0                         # map(0)
         */
        assertEquals(
            expected = "a0",
            actual = format.encodeToHexString(
                serializer = NullableByteStringDefaultNull.serializer(),
                value = NullableByteStringDefaultNull(byteString = null)
            )
        )
    }

    test("testWriteCustomByteString") {
        assertEquals(
            expected = underlyingCbor.encodeToHexString(TypeWithCustomByteString(CustomByteString(0x11, 0x22, 0x33))),
            actual = format.encodeToHexString(TypeWithCustomByteString(CustomByteString(0x11, 0x22, 0x33)))
        )
    }

    test("testWriteNullableCustomByteString") {
        assertEquals(
            expected = underlyingCbor.encodeToHexString(TypeWithNullableCustomByteString(CustomByteString(0x11, 0x22, 0x33))),
            actual = format.encodeToHexString(TypeWithNullableCustomByteString(CustomByteString(0x11, 0x22, 0x33)))
        )
    }

    test("testWriteNullCustomByteString") {
        assertEquals(
            expected = underlyingCbor.encodeToHexString(TypeWithNullableCustomByteString(null)),
            actual = format.encodeToHexString(TypeWithNullableCustomByteString(null))
        )
    }

    test("testWriteValueClassWithByteString") {
        assertEquals(
            expected = "43112233",
            actual = format.encodeToHexString(ValueClassWithByteString(byteArrayOf(0x11, 0x22, 0x33)))
        )
    }

    test("testWriteValueClassCustomByteString") {
        assertEquals(
            expected = "43112233",
            actual = format.encodeToHexString(ValueClassWithCustomByteString(CustomByteString(0x11, 0x22, 0x33)))
        )
    }

    test("testWriteValueClassWithUnlabeledByteString") {
        assertEquals(
            expected = "43112233",
            actual = format.encodeToHexString(ValueClassWithUnlabeledByteString(ValueClassWithUnlabeledByteString.Inner(byteArrayOf(0x11, 0x22, 0x33))))
        )
    }
}
