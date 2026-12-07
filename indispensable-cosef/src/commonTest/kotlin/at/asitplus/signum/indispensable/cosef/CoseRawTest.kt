package at.asitplus.signum.indispensable.cosef

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.internals.test.cborDataItem
import at.asitplus.testballoon.matrix.*
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.property.Arb
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray
import kotlin.reflect.KClass

/** A message type: its tag, an untagged message of that type, and how its own parser reads bytes. */
private class MessageType(
    val name: String,
    val tag: ULong,
    val tagHex: String,
    val untaggedHex: String,
    val type: KClass<out CoseRaw>,
    val parse: (ByteArray) -> CoseRaw,
) {
    val tagged: ByteArray get() = (tagHex + untaggedHex).hexToByteArray()
    val untagged: ByteArray get() = untaggedHex.hexToByteArray()
}

private val messageTypes = listOf(
    // 18([h'A10126', {}, h'', h'0102'])
    MessageType("COSE_Sign1", 18uL, "D2", "8443A10126A040420102", CoseSign1.Raw::class) { CoseSign1.Raw(it) },
    // 17([h'A10105', {}, h'', h'0102'])
    MessageType("COSE_Mac0", 17uL, "D1", "8443A10105A040420102", CoseMac0.Raw::class) { CoseMac0.Raw(it) },
    // 98([h'', {}, h'', [[h'', {}, h'']]])
    MessageType("COSE_Sign", 98uL, "D862", "8440A040818340A040", CoseSign.Raw::class) { CoseSign.Raw(it) },
)

@Serializable
private data class Envelope(val sender: String, val message: CoseRaw)

private fun decodeCoseRaw(bytes: ByteArray): CoseRaw = coseCompliantSerializer.decodeFromByteArray<CoseRaw>(bytes)

val CoseRawTest by matrixSuite {
    data("message types", messageTypes, nameFn = { it.name }) - { type ->
        "the companion tag constant is the RFC 9052 tag" {
            val constant = when (type.type) {
                CoseSign1.Raw::class -> CoseSign1.CBOR_TAG
                CoseMac0.Raw::class -> CoseMac0.CBOR_TAG
                else -> CoseSign.CBOR_TAG
            }
            constant shouldBe type.tag
        }

        "a tagged message decodes as CoseRaw to its own raw type" {
            type.type.isInstance(decodeCoseRaw(type.tagged)) shouldBe true
        }

        "a tagged message decodes as CoseRaw to what its own parser reads" {
            decodeCoseRaw(type.tagged) shouldBe type.parse(type.tagged)
        }

        "a tagged message decoded as CoseRaw re-encodes byte-exactly, since CoseRaw always writes the tag" {
            coseCompliantSerializer.encodeToByteArray<CoseRaw>(decodeCoseRaw(type.tagged)) shouldBe type.tagged
        }

        "an untagged message fails as CoseRaw, since its type is unknown" {
            shouldThrow<SerializationException> { decodeCoseRaw(type.untagged) }
        }

        "an untagged message still decodes with its own serializer" {
            type.parse(type.untagged).encodeToByteArray() shouldBe type.untagged
        }

        "a message received untagged encodes as CoseRaw with its tag, so that CoseRaw decodes it again" {
            val received = type.parse(type.untagged)
            coseCompliantSerializer.encodeToByteArray<CoseRaw>(received) shouldBe type.tagged
        }

        "a tagged message is written untagged by its own encoding" {
            type.parse(type.tagged).encodeToByteArray() shouldBe type.untagged
        }

        "encodeToByteArray(tagged = true)" - {
            val encoded = type.parse(type.untagged).encodeToByteArray(tagged = true)

            "writes the tag once" {
                encoded shouldBe type.tagged
            }

            "decodes to an equal message" {
                type.parse(encoded) shouldBe type.parse(type.untagged)
            }
        }

        "a tagged message embedded in another class" - {
            val envelope = Envelope("alice", decodeCoseRaw(type.tagged))
            val bytes = coseCompliantSerializer.encodeToByteArray(envelope)
            val decoded = coseCompliantSerializer.decodeFromByteArray<Envelope>(bytes)

            "decodes to an equal envelope" {
                decoded shouldBe envelope
            }

            "keeps its tag through CoseRaw" {
                decoded.message.encodeToByteArray(tagged = true) shouldBe type.tagged
                bytes.toHexString().contains(type.tagged.toHexString()) shouldBe true
            }
        }

        property(
            "a tagged item is accepted and rejected as CoseRaw exactly as by its own parser",
            Arb.cborDataItem(),
            iterations = 64,
            nameFn = { index, item -> "$index: ${item.toHexString().take(40)}" },
        ) test { item ->
            val bytes = type.tagHex.hexToByteArray() + item
            val viaCoseRaw = catchingUnwrapped { decodeCoseRaw(bytes) }
            val viaParser = catchingUnwrapped { type.parse(bytes) }
            viaCoseRaw.getOrNull() shouldBe viaParser.getOrNull()
            viaCoseRaw.exceptionOrNull()?.shouldBeInstanceOf<SerializationException>()
        }
    }

    "a message with another COSE tag fails as CoseRaw" - {
        data(
            listOf(
                // 16([h'', {}, h'']): COSE_Encrypt0
                "COSE_Encrypt0 (16)" to "D08340A040",
                // 96([h'', {}, h'', []]): COSE_Encrypt
                "COSE_Encrypt (96)" to "D8608440A04080",
                // 97([h'', {}, h'', h'', []]): COSE_Mac
                "COSE_Mac (97)" to "D8618540A0404080",
                // 24(h''): an embedded data item, no COSE message
                "embedded CBOR (24)" to "D81840",
            ),
            nameFn = { it.first },
        ) test { (_, hex) ->
            shouldThrow<SerializationException> { decodeCoseRaw(hex.hexToByteArray()) }
        }
    }

    "a tag that does not match the structure fails as CoseRaw" {
        // 18([h'', {}, h'', [[h'', {}, h'']]]): a COSE_Sign under the COSE_Sign1 tag
        shouldThrow<SerializationException> { decodeCoseRaw("D28440A040818340A040".hexToByteArray()) }
    }

    "a typed view" - {
        "COSE_Sign1 prints as its raw message" {
            val signed = fakeRs256CoseSigner().sign1(RS256_HEADER, CONTENT)
            signed.toString() shouldBe signed.raw.toString()
        }

        "COSE_Mac0 prints as its raw message" {
            val mac = CoseMac0<TestCoseHeader, ByteArray>("D18443A10105A040420102".hexToByteArray())
            mac.toString() shouldBe mac.raw.toString()
        }

        "COSE_Sign prints as its raw message" {
            val signed = fakeRs256CoseSigner().sign(
                CoseHeaderWrapped(EmptyCoseHeader),
                CONTENT,
                listOf(CoseHeaderWrapped(RS256_HEADER)),
                ByteArraySerializer(),
            )
            signed.toString() shouldBe signed.raw.toString()
        }

        "MAC tag is the raw message's plainTag" {
            val mac = CoseMac0<TestCoseHeader, ByteArray>("D18443A10105A040420102".hexToByteArray())
            mac.tag shouldBe mac.raw.plainTag
        }
    }
}
