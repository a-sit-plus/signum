@file:OptIn(ExperimentalSerializationApi::class, SignumInternals::class)

package at.asitplus.signum.indispensable.cosef.io

import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseContentType
import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.cosef.CoseIdentifier
import at.asitplus.signum.indispensable.cosef.CoseMac0
import at.asitplus.signum.indispensable.cosef.CoseRaw
import at.asitplus.signum.indispensable.cosef.CoseSign
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.internals.test.cborDataItem
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.property.Arb
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.cbor.CborLabel

/** A COSE structure, as bytes that [coseCompliantSerializer] decodes with [serializer]. */
private class RefusalStructure<T>(val name: String, val serializer: KSerializer<T>, hex: String) {
    val bytes = hex.hexToByteArray()

    fun decodeWithCoseCompliantSerializer(): T = coseCompliantSerializer.decodeFromByteArray(serializer, bytes)

    fun roundTripWithCoseCompliantSerializer(): ByteArray =
        coseCompliantSerializer.encodeToByteArray(serializer, decodeWithCoseCompliantSerializer())

    fun decodeWithPlainCbor(): T = structuredCose.cbor.decodeFromByteArray(serializer, bytes)

    fun encodeWithPlainCbor(): ByteArray =
        structuredCose.cbor.encodeToByteArray(serializer, decodeWithCoseCompliantSerializer())
}

@Serializable
private data class RefusalDelivery(val sender: String, val message: CoseSign1.Raw)

@Serializable
private data class RefusalRawField(
    val before: Long,
    @Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw,
    val after: String,
)

@Serializable
private data class RefusalAlgorithmHeader(
    @CborLabel(1) @SerialName("alg") override val algorithm: CoseAlgorithm? = null,
) : CoseHeader

/** A class without [CborRaw], whose serializers decode an `int / tstr` item. */
@Serializable
private data class RefusalLabels(
    @CborLabel(3) @SerialName("content type") val contentType: CoseContentType,
    @CborLabel(4) @SerialName("labels") val labels: List<CoseIdentifier>,
)

private val refusalStructures = listOf(
    // [h'A10126', {}, h'', h'0102']
    RefusalStructure("a COSE_Sign1.Raw", CoseSign1.Raw.serializer(), "8443A10126A040420102"),
    // [h'A10105', {}, h'', h'0102']
    RefusalStructure("a COSE_Mac0.Raw", CoseMac0.Raw.serializer(), "8443A10105A040420102"),
    // [h'', {}, h'', [[h'', {}, h'']]]
    RefusalStructure("a COSE_Sign.Raw", CoseSign.Raw.serializer(), "8440A040818340A040"),
    // 18([h'A10126', {}, h'', h'0102'])
    RefusalStructure("a tagged COSE_Sign1 as CoseRaw", CoseRaw.serializer(), "D28443A10126A040420102"),
    // [h'A10126', {}, h'', h'0102']
    RefusalStructure(
        "a typed COSE_Sign1",
        CoseSign1.serializer(RefusalAlgorithmHeader.serializer(), ByteArraySerializer()),
        "8443A10126A040420102",
    ),
    // {"sender": "alice", "message": [h'A10126', {}, h'', h'0102']}
    RefusalStructure(
        "a COSE_Sign1.Raw embedded in another class",
        RefusalDelivery.serializer(),
        "A266" + "73656E646572" + "65" + "616C696365" + "67" + "6D657373616765" + "8443A10126A040420102",
    ),
)

/** The [SerializationException] a plain `Cbor` throws for a [CborRaw]: its message names `coseCompliantSerializer`. */
private inline fun shouldBeRefused(block: () -> Any?) {
    val _ = shouldThrow<SerializationException> { block() }.message shouldContain "coseCompliantSerializer"
}

val PlainCborRefusalTest by matrixSuite {
    data("COSE structures", refusalStructures, nameFn = { it.name }) - { structure ->
        "decode and re-encode byte-exactly through coseCompliantSerializer" {
            structure.roundTripWithCoseCompliantSerializer() shouldBe structure.bytes
        }

        "are refused by a plain Cbor on decoding, which names coseCompliantSerializer" {
            shouldBeRefused { structure.decodeWithPlainCbor() }
        }

        "are refused by a plain Cbor on encoding, which names coseCompliantSerializer" {
            shouldBeRefused { structure.encodeWithPlainCbor() }
        }
    }

    "a CborRaw in a class field" - {
        property(
            "is refused by a plain Cbor on decoding, whatever the item",
            Arb.cborDataItem(),
            iterations = 64,
            nameFn = { index, item -> "$index: ${item.toHexString().take(40)}" },
        ) test { item ->
            // {"before": 1, "raw": <item>, "after": "x"}
            val input = "A3666265666F72650163726177".hexToByteArray() + item + "6561667465726178".hexToByteArray()
            shouldBeRefused { structuredCose.cbor.decodeFromByteArray(RefusalRawField.serializer(), input) }
        }

        property(
            "is refused by a plain Cbor on encoding, whatever the item",
            Arb.cborDataItem(),
            iterations = 64,
            nameFn = { index, item -> "$index: ${item.toHexString().take(40)}" },
        ) test { item ->
            shouldBeRefused {
                structuredCose.cbor.encodeToByteArray(
                    RefusalRawField.serializer(),
                    RefusalRawField(1, CborRaw.deserialize(item), "x"),
                )
            }
        }
    }

    "a class without CborRaw" - {
        val labels = RefusalLabels(
            contentType = CoseContentType.MediaType("application/example"),
            labels = listOf(CoseIdentifier.Numeric(-65537), CoseIdentifier.Text("x")),
        )
        val bytes = coseCompliantSerializer.encodeToByteArray(RefusalLabels.serializer(), labels)

        "still encodes through a plain Cbor as through coseCompliantSerializer" {
            structuredCose.cbor.encodeToByteArray(RefusalLabels.serializer(), labels) shouldBe bytes
        }

        "still decodes through a plain Cbor as through coseCompliantSerializer" {
            structuredCose.cbor.decodeFromByteArray(RefusalLabels.serializer(), bytes) shouldBe labels
        }
    }
}
