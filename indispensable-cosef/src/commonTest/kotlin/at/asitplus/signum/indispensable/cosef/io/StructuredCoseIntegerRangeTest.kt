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

/** Signed integer reads reject values outside their type's range, which kotlinx would wrap (2^32 - 7 to -7). */
val StructuredCoseIntegerRangeTest by matrixSuite {
    data("coseCompliantSerializer rejects", wrapCases, nameFn = { it.name }) test { case ->
        shouldThrow<SerializationException> {
            coseCompliantSerializer.decodeFromByteArray(case.serializer, case.hex.hexToBytes())
        }
    }
}
