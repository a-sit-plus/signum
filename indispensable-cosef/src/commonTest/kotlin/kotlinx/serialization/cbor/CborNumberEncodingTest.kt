/*
 * Adapted from kotlinx.serialization v1.13.0 (formats/cbor/commonTest) for Signum.
 */
@file:OptIn(ExperimentalUnsignedTypes::class)

package kotlinx.serialization.cbor

import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import kotlinx.serialization.*
import kotlinx.serialization.builtins.*
import kotlin.test.*

val CborNumberEncodingTest by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {

    // 0-23 packs into a single byte
    test("testEncodingLengthOfTinyNumbers") {
        val tinyNumbers = listOf(0, 1, 23)
        for (number in tinyNumbers) {
            assertEquals(
                expected = 1,
                actual = format.encodeToByteArray(number).size,
                "when encoding value '$number'"
            )
        }
    }

    // 24..(2^8-1) packs into 2 bytes
    test("testEncodingLengthOf8BitNumbers") {
        val tinyNumbers = listOf(24, 127, 128, 255)
        for (number in tinyNumbers) {
            assertEquals(
                expected = 2,
                actual = format.encodeToByteArray(number).size,
                "when encoding value '$number'"
            )
        }
    }

    // 2^8..(2^16-1) packs into 3 bytes
    test("testEncodingLengthOf16BitNumbers") {
        val tinyNumbers = listOf(256, 32767, 32768, 65535)
        for (number in tinyNumbers) {
            assertEquals(
                expected = 3,
                actual = format.encodeToByteArray(number).size,
                "when encoding value '$number'"
            )
        }
    }

    // 2^16..(2^32-1) packs into 5 bytes
    test("testEncodingLengthOf32BitNumbers") {
        val tinyNumbers = listOf(65536, 2147483647, 2147483648, 4294967295)
        for (number in tinyNumbers) {
            assertEquals(
                expected = 5,
                actual = format.encodeToByteArray(number).size,
                "when encoding value '$number'"
            )
        }
    }

    // 2^32+ packs into 9 bytes
    test("testEncodingLengthOfLargeNumbers") {
        val tinyNumbers = listOf(4294967296, 8589934592)
        for (number in tinyNumbers) {
            assertEquals(
                expected = 9,
                actual = format.encodeToByteArray(number).size,
                "when encoding value '$number'"
            )
        }
    }

    test("testEncodingLargestPositiveTinyNumber") {
        assertEquals(
            expected = byteArrayOf(23).toList(),
            actual = format.encodeToByteArray(23).toList(),
        )
    }

    test("testDecodingLargestPositiveTinyNumber") {
        assertEquals(
            expected = 23,
            actual = format.decodeFromByteArray(byteArrayOf(23)),
        )
    }


    test("testEncodingLargestNegativeTinyNumber") {
        assertEquals(
            expected = byteArrayOf(55).toList(),
            actual = format.encodeToByteArray(-24).toList(),
        )
    }

    test("testDecodingLargestNegativeTinyNumber") {
        assertEquals(
            expected = -24,
            actual = format.decodeFromByteArray(byteArrayOf(55)),
        )
    }

    test("testEncodingLargestPositive8BitNumber") {
        val bytes = listOf(24, 255).map { it.toByte() }
        assertEquals(
            expected = bytes,
            actual = format.encodeToByteArray(255).toList(),
        )
    }

    test("testDecodingLargestPositive8BitNumber") {
        val bytes = listOf(24, 255).map { it.toByte() }.toByteArray()
        assertEquals(
            expected = 255,
            actual = format.decodeFromByteArray(bytes),
        )
    }

    test("testEncodingLargestNegative8BitNumber") {
        val bytes = listOf(56, 255).map { it.toByte() }
        assertEquals(
            expected = bytes,
            actual = format.encodeToByteArray(-256).toList(),
        )
    }

    test("testDecodingLargestNegative8BitNumber") {
        val bytes = listOf(56, 255).map { it.toByte() }.toByteArray()
        assertEquals(
            expected = -256,
            actual = format.decodeFromByteArray(bytes),
        )
    }

    test("testEncodingLargestPositive16BitNumber") {
        val bytes = listOf(25, 255, 255).map { it.toByte() }
        assertEquals(
            expected = bytes,
            actual = format.encodeToByteArray(65535).toList(),
        )
    }

    test("testDecodingLargestPositive16BitNumber") {
        val bytes = listOf(25, 255, 255).map { it.toByte() }.toByteArray()
        assertEquals(
            expected = 65535,
            actual = format.decodeFromByteArray(bytes),
        )
    }

    test("testEncodingLargestNegative16BitNumber") {
        val bytes = listOf(57, 255, 255).map { it.toByte() }
        assertEquals(
            expected = bytes,
            actual = format.encodeToByteArray(-65536).toList(),
        )
    }

    test("testDecodingLargestNegative16BitNumber") {
        val bytes = listOf(57, 255, 255).map { it.toByte() }.toByteArray()
        assertEquals(
            expected = -65536,
            actual = format.decodeFromByteArray(bytes),
        )
    }

    test("testEncodingLargestPositive32BitNumber") {
        val bytes = listOf(26, 255, 255, 255, 255).map { it.toByte() }
        assertEquals(
            expected = bytes,
            actual = format.encodeToByteArray(4294967295).toList(),
        )
    }

    test("testDecodingLargestPositive32BitNumber") {
        val bytes = listOf(26, 255, 255, 255, 255).map { it.toByte() }.toByteArray()
        assertEquals(
            expected = 4294967295,
            actual = format.decodeFromByteArray(bytes),
        )
    }

    test("testEncodingLargestNegative32BitNumber") {
        val bytes = listOf(58, 255, 255, 255, 255).map { it.toByte() }
        assertEquals(
            expected = bytes,
            actual = format.encodeToByteArray(-4294967296).toList(),
        )
    }

    test("testDecodingLargestNegative32BitNumber") {
        val bytes = listOf(58, 255, 255, 255, 255).map { it.toByte() }.toByteArray()
        assertEquals(
            expected = -4294967296,
            actual = format.decodeFromByteArray(bytes),
        )
    }

    test("testEncodingUnsignedValuesAsPositiveInteger") {
        assertEquals(expected = "18c8", actual = format.encodeToHexString(UByte.serializer(), 200u))
        assertEquals(expected = "197d00", actual = format.encodeToHexString(UShort.serializer(), 32000u))
        assertEquals(expected = "1a80000000", actual = format.encodeToHexString(UInt.serializer(), 2147483648u))
        assertEquals(
            expected = "1b8000000000000000",
            actual = format.encodeToHexString(ULong.serializer(), 9223372036854775808uL)
        )
        assertEquals(expected = underlyingCbor.encodeToHexString(UByteArraySerializer(), ubyteArrayOf(208u)), actual = format.encodeToHexString(UByteArraySerializer(), ubyteArrayOf(208u)))
        assertEquals(
            expected = underlyingCbor.encodeToHexString(UShortArraySerializer(), ushortArrayOf(32768u)),
            actual = format.encodeToHexString(UShortArraySerializer(), ushortArrayOf(32768u))
        )
        assertEquals(
            expected = underlyingCbor.encodeToHexString(UIntArraySerializer(), uintArrayOf(2147483648u)),
            actual = format.encodeToHexString(UIntArraySerializer(), uintArrayOf(2147483648u))
        )
        assertEquals(
            expected = underlyingCbor.encodeToHexString(ULongArraySerializer(), ulongArrayOf(9223372036854775808uL)),
            actual = format.encodeToHexString(ULongArraySerializer(), ulongArrayOf(9223372036854775808uL))
        )
    }

    test("testDecodingLegacySignedEncodingOfUnsignedValues") {
        assertEquals(expected = 200u, actual = format.decodeFromHexString(UByte.serializer(), "3837"))
        assertEquals(expected = 32768u, actual = format.decodeFromHexString(UShort.serializer(), "397fff"))
        assertEquals(expected = 2147483648u, actual = format.decodeFromHexString(UInt.serializer(), "3a7fffffff"))
        assertEquals(
            expected = 9223372036854775808uL,
            actual = format.decodeFromHexString(ULong.serializer(), "3b7fffffffffffffff")
        )
        assertContentEquals(expected = ubyteArrayOf(208u), actual = format.decodeFromHexString("9f382fff"))
        assertContentEquals(expected = ushortArrayOf(32768u), actual = format.decodeFromHexString("9f397fffff"))
        assertContentEquals(expected = uintArrayOf(2147483648u), actual = format.decodeFromHexString("9f3a7fffffffff"))
        assertContentEquals(
            expected = ulongArrayOf(9223372036854775808uL),
            actual = format.decodeFromHexString("9f3b7fffffffffffffffff")
        )
    }

    test("testUnsignedArrayMixedDecoding") {
        assertContentEquals(expected = ubyteArrayOf(208u, 208u), actual = format.decodeFromHexString("9f382f18d0ff"))
        assertContentEquals(
            expected = ushortArrayOf(32768u, 32768u),
            actual = format.decodeFromHexString("9f397fff198000ff")
        )
        assertContentEquals(
            expected = uintArrayOf(2147483648u, 2147483648u),
            actual = format.decodeFromHexString("9f3a7fffffff1a80000000ff")
        )
        assertContentEquals(
            expected = ulongArrayOf(9223372036854775808uL, 9223372036854775808uL),
            actual = format.decodeFromHexString("9f3b7fffffffffffffff1b8000000000000000ff")
        )
    }
}
