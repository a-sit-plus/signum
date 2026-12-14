// Target: module indispensable-cosef, source set commonTest
// Path:   indispensable-cosef/src/commonTest/kotlin/at/asitplus/signum/indispensable/cosef/io/SweepCoseIntRangeTest.kt
//
// Finding: StructuredCose range-checks decodeLong / decodeLongElement only. Its KDoc says "kotlinx range-checks
// decodeInt, decodeShort and decodeByte itself", but kotlinx's nextNumberWithinRange also accepts 0..UInt.MAX_VALUE
// (0..UShort.MAX_VALUE, 0..UByte.MAX_VALUE) and then calls toInt()/toShort(), so 2^32 - 7 reads as -7 and 0xFFFF as -1.
// decodeInt, decodeShort, decodeByte and their *Element variants are delegated unchecked (StructuredCose.kt:173-176,
// 336-339); the library's own serializers avoid them (decodeIntExact), but every Int/Short/Byte field of an
// application header model, claim set or payload is affected.
package at.asitplus.signum.indispensable.cosef.io

import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.cbor.CborLabel

@OptIn(ExperimentalSerializationApi::class)
@Serializable
private data class SmallIntHolder(
    @CborLabel(1) val nullableInt: Int? = null,
    @CborLabel(2) val int: Int = 0,
    @CborLabel(3) val short: Short = 0,
    @CborLabel(4) val byte: Byte = 0,
)

private class WrapCase(val name: String, val serializer: KSerializer<*>, val hex: String)

private val wrapCases = listOf(
    WrapCase("an Int value of 2^32 - 7 (would read as -7)", Int.serializer(), "1AFFFFFFF9"),
    WrapCase("a nullable Int element of 2^32 - 7 (would read as -7)", SmallIntHolder.serializer(), "A1" + "01" + "1AFFFFFFF9"),
    WrapCase("an Int element of 2^32 - 7 (would read as -7)", SmallIntHolder.serializer(), "A1" + "02" + "1AFFFFFFF9"),
    WrapCase("a Short element of 2^16 - 1 (would read as -1)", SmallIntHolder.serializer(), "A1" + "03" + "19FFFF"),
    WrapCase("a Byte element of 255 (would read as -1)", SmallIntHolder.serializer(), "A1" + "04" + "18FF"),
)

private fun String.hexToBytes(): ByteArray = chunked(2).map { it.toInt(16).toByte() }.toByteArray()

val SweepCoseIntRangeTest by matrixSuite {
    data("coseCompliantSerializer rejects", wrapCases, nameFn = { it.name }) test { case ->
        shouldThrow<SerializationException> {
            coseCompliantSerializer.decodeFromByteArray(case.serializer, case.hex.hexToBytes())
        }
    }
}
