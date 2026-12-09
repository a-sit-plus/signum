package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.cosef.io.structuredCose
import at.asitplus.signum.internals.test.cborDataItem
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.property.Arb
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.cbor.CborLabel

private fun bytes(hex: String) = hex.replace(" ", "").hexBytes()
private fun keySet(bytes: ByteArray) = coseCompliantSerializer.decodeFromByteArray(CoseKeySet.serializer(), bytes)

/** `{1: 4 (Symmetric), 2: h'01', -1: h'010203'}` */
private const val SYMMETRIC_KEY = "a3 01 04 02 41 01 20 43 010203"

/** `{1: 3 (RSA), -1: h'010203', -2: h'010001'}` */
private const val RSA_KEY = "a3 01 03 20 43 010203 21 43 010001"

@Serializable
private class KeySetHolder(@CborLabel(1) val keys: CoseKeySet, @CborLabel(2) val after: Int)

/** [CoseKeySet], the COSE_KeySet of RFC 9052 Section 7. */
val CoseKeySetTest by matrixSuite {

    val twoKeys = bytes("82 $SYMMETRIC_KEY $RSA_KEY")

    "decodes every key of the array, in order" {
        keySet(twoKeys).keys.map { it.type } shouldBe listOf(CoseKeyType.SYMMETRIC, CoseKeyType.RSA)
    }

    "decodes each key as CoseKey does" {
        keySet(twoKeys).keys shouldBe listOf(
            coseCompliantSerializer.decodeFromByteArray(CoseKey.serializer(), bytes(SYMMETRIC_KEY)),
            coseCompliantSerializer.decodeFromByteArray(CoseKey.serializer(), bytes(RSA_KEY)),
        )
    }

    "encodes to the array it was decoded from" {
        coseCompliantSerializer.encodeToByteArray(CoseKeySet.serializer(), keySet(twoKeys)) shouldBe twoKeys
    }

    "decodes when embedded in a class" {
        val holder = coseCompliantSerializer.decodeFromByteArray(
            KeySetHolder.serializer(), bytes("a2 01 82 $SYMMETRIC_KEY $RSA_KEY 02 07")
        )
        holder.keys shouldBe keySet(twoKeys)
    }

    "decodes an empty array, as josef decodes an empty JWK Set" {
        keySet(bytes("80")).keys shouldBe emptyList()
    }

    "refuses an item that is no array" {
        shouldThrow<SerializationException> { keySet(bytes(SYMMETRIC_KEY)) }
    }

    "refuses plain kotlinx Cbor, naming coseCompliantSerializer" {
        shouldThrow<SerializationException> {
            @OptIn(SignumInternals::class) structuredCose.cbor.decodeFromByteArray(CoseKeySet.serializer(), twoKeys)
        }.message shouldContain "coseCompliantSerializer"
    }

    property(
        "any CBOR item decodes as a key set or throws SerializationException",
        Arb.cborDataItem(),
        iterations = 256,
        nameFn = { index, value -> "$index: ${value.toHexString().take(40)}" },
    ) test { input ->
        val failure = try {
            val _ = keySet(input)
            null
        } catch (e: Throwable) {
            e
        }
        if (failure != null) failure.shouldBeInstanceOf<SerializationException>()
    }
}
