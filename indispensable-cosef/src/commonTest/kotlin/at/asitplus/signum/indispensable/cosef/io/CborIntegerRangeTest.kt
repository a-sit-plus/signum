package at.asitplus.signum.indispensable.cosef.io

import at.asitplus.signum.indispensable.cosef.CoseAlgorithmSerializer
import at.asitplus.signum.indispensable.io.InstantLongSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerializationException
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.cbor.CborLabel
import kotlinx.serialization.decodeFromByteArray

/** A CBOR unsigned integer in its 8-byte form. */
private fun uint64(value: ULong) = byteArrayOf(0x1B) + ByteArray(8) { (value shr (56 - 8 * it)).toByte() }

/** A one-entry CBOR map with integer label [label] and the item [value]. */
private fun entry(label: Int, value: ByteArray) = byteArrayOf(0xA1.toByte(), label.toByte()) + value

@OptIn(ExperimentalSerializationApi::class)
@Serializable
private data class Holder(@CborLabel(1) val signed: Long? = null, @CborLabel(2) val unsigned: ULong? = null)

private val beyondLong = uint64(1uL shl 63)

val CborIntegerRangeTest by matrixSuite {

    "COSE algorithm 2^64 - 7 does not alias ES256 (-7)" {
        shouldThrow<SerializationException> {
            coseCompliantSerializer.decodeFromByteArray(CoseAlgorithmSerializer, uint64(ULong.MAX_VALUE - 6u))
        }
    }

    "A NumericDate of 2^63 does not decode as a date in the distant past" {
        shouldThrow<SerializationException> {
            coseCompliantSerializer.decodeFromByteArray(InstantLongSerializer, beyondLong)
        }
    }

    "A Long of 2^63" - {
        "is rejected as a value" {
            shouldThrow<SerializationException> { coseCompliantSerializer.decodeFromByteArray(Long.serializer(), beyondLong) }
        }
        "is rejected as a class element" {
            shouldThrow<SerializationException> { coseCompliantSerializer.decodeFromByteArray<Holder>(entry(1, beyondLong)) }
        }
    }

    "Long.MAX_VALUE still decodes as a class element" {
        coseCompliantSerializer.decodeFromByteArray<Holder>(entry(1, uint64(Long.MAX_VALUE.toULong())))
            .signed shouldBe Long.MAX_VALUE
    }

    "ULong keeps the full unsigned range" - {
        "as a value" {
            coseCompliantSerializer.decodeFromByteArray(ULong.serializer(), uint64(ULong.MAX_VALUE)) shouldBe ULong.MAX_VALUE
        }
        "as a class element" {
            coseCompliantSerializer.decodeFromByteArray<Holder>(entry(2, uint64(ULong.MAX_VALUE)))
                .unsigned shouldBe ULong.MAX_VALUE
        }
    }
}
