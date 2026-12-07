/*
 * Copyright 2017-2023 JetBrains s.r.o. Use of this source code is governed by the Apache 2.0 license.
 * Adapted from kotlinx.serialization v1.13.0 (formats/cbor/commonTest) for Signum.
 */

package kotlinx.serialization.cbor

import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import kotlinx.serialization.*
import kotlin.test.*


val CborDefiniteLengthTest by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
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

    test("readCollections") {
        val cbor = format
        val arrayEncoded = cbor.encodeToByteArray(byteArrayOf(1, 2, 3, 4, 5))
        val fpArrayEncoded = cbor.encodeToByteArray(floatArrayOf(1.0f, 2.0f, 3.0f))
        val charArrayEncoded = cbor.encodeToByteArray(charArrayOf('a', 'b'))
        val listEncoded = cbor.encodeToByteArray(arrayListOf("a", "b", "c"))
        val mapEncoded = cbor.encodeToByteArray(mapOf("a" to 1, "b" to 2, "c" to 3))

        assertContentEquals(byteArrayOf(1, 2, 3, 4, 5), cbor.decodeFromByteArray(arrayEncoded))
        // dropped: decoding the encoded ByteArray as Short/Int/Long/UByte/UShort/UInt/ULong arrays and Array<Int> (needs alwaysUseByteString = false)

        assertContentEquals(floatArrayOf(1.0f, 2.0f, 3.0f), cbor.decodeFromByteArray(fpArrayEncoded))
        assertContentEquals(doubleArrayOf(1.0, 2.0, 3.0), cbor.decodeFromByteArray(fpArrayEncoded))

        assertContentEquals(charArrayOf('a', 'b'), cbor.decodeFromByteArray(charArrayEncoded))

        assertEquals(listOf("a", "b", "c"), cbor.decodeFromByteArray(listEncoded))
        assertEquals(setOf("a", "b", "c"), cbor.decodeFromByteArray(listEncoded))
        assertEquals(linkedSetOf("a", "b", "c"), cbor.decodeFromByteArray<LinkedHashSet<String>>(listEncoded))
        assertEquals(mapOf("a" to 1, "b" to 2, "c" to 3), cbor.decodeFromByteArray(mapEncoded))
        assertEquals(linkedMapOf("a" to 1, "b" to 2, "c" to 3), cbor.decodeFromByteArray(mapEncoded))
    }
}
