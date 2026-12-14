package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.pki.CertificateChainBytes
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.cosef.io.structuredCose
import at.asitplus.testballoon.matrix.*
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import io.matthewnelson.encoding.base16.Base16
import io.matthewnelson.encoding.core.Decoder.Companion.decodeToByteArray
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray

private fun hex(s: String) = s.replace(" ", "").uppercase().decodeToByteArray(Base16())

val CoseDecodingTest by matrixSuite {

    "Payload" - {
        // {1: 1 (non-preferred encoding), "x": 24(h'01')}
        val rawPayload = CborRaw.deserialize(hex("a2 011801 6178 d8184101"))
        val signedRaw = hex("8445 a101390100 a0 4a a20118016178d8184101 43626172")
        val macedRaw = hex("8443 a10105 a0 4a a20118016178d8184101 43010203")

        "a CborRaw payload" - {
            "is signed verbatim, without tag 24" {
                fakeRs256CoseSigner().sign1(RS256_HEADER, rawPayload, CborRaw.ByteStringSerializer, TestCoseHeader.serializer())
                    .encodeToByteArray() shouldBe signedRaw
            }

            "decodes byte-exactly from a COSE_Sign1" {
                CoseSign1.Raw(signedRaw).typed(CborRaw.ByteStringSerializer, TestCoseHeader.serializer())
                    .payload.shouldNotBeNull().encoded shouldBe rawPayload.encoded
            }

            "decodes byte-exactly from a COSE_Mac0" {
                CoseMac0.Raw(macedRaw).typed(CborRaw.ByteStringSerializer, TestCoseHeader.serializer())
                    .payload.shouldNotBeNull().encoded shouldBe rawPayload.encoded
            }

            "is authenticated verbatim" {
                CoseSign1.Raw(signedRaw).typed(CborRaw.ByteStringSerializer, TestCoseHeader.serializer())
                    .signatureInput() shouldBe COSE.sign1StructureInput(RS256_HEADER_HEX.hexBytes(), payload = rawPayload.encoded)
            }
        }

        "tag 24 payload as CborRaw keeps the tag" {
            val input = "8445A101390100A05822D818581EA167636F6E74656E7474546869732069732074686520636F6E74656E742E43626172"
            val cose = CoseSign1.Raw(hex(input)).typed(CborRaw.ByteStringSerializer, TestCoseHeader.serializer())
            cose.payload.shouldNotBeNull().tags shouldBe listOf(24uL)
            cose.payload!!.unwrapEmbedded().decodeAs(DataClass.serializer()) shouldBe DataClass("This is the content.")
        }

        val dataClass = DataClass("This is the content.")
        val plain = coseCompliantSerializer.encodeToByteArray(dataClass)
        val typedPayloads = listOf(
            "plain" to plain,
            "embedded with tag 24" to hex("d818") + coseCompliantSerializer.encodeToByteArray(ByteArraySerializer(), plain),
        )

        data("a typed payload", typedPayloads, nameFn = { it.first }) - { (_, payload) ->
            val input = hex("8443A10105A0") + coseCompliantSerializer.encodeToByteArray(ByteArraySerializer(), payload) + hex("40")

            "decodes" {
                CoseMac0.Raw(input).typed(DataClass.serializer(), TestCoseHeader.serializer()).payload shouldBe dataClass
            }

            "keeps its bytes as received" {
                CoseMac0.Raw(input).typed(DataClass.serializer(), TestCoseHeader.serializer()).raw.plainPayload shouldBe payload
            }

            "is written back unchanged" {
                CoseMac0.Raw(input).typed(DataClass.serializer(), TestCoseHeader.serializer()).encodeToByteArray() shouldBe input
            }
        }

        "typed payload: untagged byte string is not unwrapped" {
            val untaggedBstr = coseCompliantSerializer.encodeToByteArray(ByteArraySerializer(), plain)
            val input = hex("8443A10105A0") + coseCompliantSerializer.encodeToByteArray(ByteArraySerializer(), untaggedBstr) + hex("40")
            shouldThrow<SerializationException> { CoseMac0.Raw(input).typed(DataClass.serializer(), TestCoseHeader.serializer()) }
        }

        "typed payload: trailing bytes are rejected" {
            val trailing = plain + 0x00
            val input = hex("8443A10105A0") + coseCompliantSerializer.encodeToByteArray(ByteArraySerializer(), trailing) + hex("40")
            shouldThrow<SerializationException> { CoseMac0.Raw(input).typed(DataClass.serializer(), TestCoseHeader.serializer()) }
        }

        "nil and empty byte string" - {
            val nilInput = hex("8443A10105A0F640")
            val emptyInput = hex("8443A10105A04040")

            "nil decodes to a detached payload" {
                val nil = CoseMac0<TestCoseHeader, ByteArray>(nilInput)
                nil.payload.shouldBeNull()
                nil.isDetached shouldBe true
            }

            "an empty byte string decodes to an empty payload" {
                val empty = CoseMac0<TestCoseHeader, ByteArray>(emptyInput)
                empty.payload.shouldNotBeNull().shouldBeEmpty()
                empty.isDetached shouldBe false
            }

            "an empty byte string is written back unchanged" {
                CoseMac0<TestCoseHeader, ByteArray>(emptyInput).encodeToByteArray() shouldBe emptyInput
            }

            "make different messages" {
                (CoseMac0<TestCoseHeader, ByteArray>(emptyInput) == CoseMac0<TestCoseHeader, ByteArray>(nilInput)) shouldBe false
            }

            // zero bytes are no CBOR data item
            "an empty byte string is rejected as a data class" {
                shouldThrow<SerializationException> { CoseMac0<TestCoseHeader, DataClass>(emptyInput) }
            }

            "an empty byte string is rejected as a CborRaw" {
                shouldThrow<SerializationException> {
                    CoseMac0.Raw(emptyInput).typed(CborRaw.ByteStringSerializer, TestCoseHeader.serializer())
                }
            }

            "nil decodes to null as a data class" {
                CoseMac0<TestCoseHeader, DataClass>(nilInput).payload.shouldBeNull()
            }
        }
    }

    "Labels" - {
        val labels = ListSerializer(CoseIdentifier.serializer())

        "integer and text labels" {
            coseCompliantSerializer.decodeFromByteArray(labels, hex("85 01 20 6161 3a7fffffff 1a7fffffff")) shouldBe listOf(
                CoseIdentifier.Numeric(1),
                CoseIdentifier.Numeric(-1),
                CoseIdentifier.Text("a"),
                CoseIdentifier.Numeric(Int.MIN_VALUE),
                CoseIdentifier.Numeric(Int.MAX_VALUE),
            )
        }

        val outOfRange = listOf(
            "2^31" to "1a80000000",
            "2^32-1" to "1affffffff",
            "2^32" to "1b0000000100000000",
            "-2^31-1" to "3a80000000",
            "-2^63" to "3b7fffffffffffffff",
        )

        data("labels out of Int range are rejected", outOfRange, nameFn = { it.first }) test { (_, label) ->
            shouldThrow<SerializationException> {
                coseCompliantSerializer.decodeFromByteArray(labels, hex("82 $label 6161"))
            }
        }

        "crit with mixed labels, followed by further header parameters" {
            // {2: [1, "x", -2], 4: h'31'}
            val header = coseCompliantSerializer.decodeFromByteArray<TestCoseHeader>(hex("a2 02 83 01 6178 21 04 4131"))
            header.crit shouldBe listOf(
                CoseIdentifier.Numeric(1),
                CoseIdentifier.Text("x"),
                CoseIdentifier.Numeric(-2),
            )
            header.keyId shouldBe byteArrayOf(0x31)
        }

        "crit with label out of Int range is rejected" {
            shouldThrow<SerializationException> {
                coseCompliantSerializer.decodeFromByteArray<TestCoseHeader>(hex("a2 02 82 1a80000000 6178 04 4131"))
            }
        }

        "content type out of Int range is rejected" {
            coseCompliantSerializer.decodeFromByteArray<TestCoseHeader>(hex("a1 03 192710")).contentType shouldBe
                    CoseContentType.ContentFormat(10000)
            coseCompliantSerializer.decodeFromByteArray<TestCoseHeader>(hex("a1 03 6a746578742f706c61696e")).contentType shouldBe
                    CoseContentType.MediaType("text/plain")
            shouldThrow<SerializationException> {
                coseCompliantSerializer.decodeFromByteArray<TestCoseHeader>(hex("a1 03 1affffffff"))
            }
        }
    }

    "Algorithms" - {
        "unknown algorithm is rejected cleanly" {
            shouldThrow<SerializationException> {
                coseCompliantSerializer.decodeFromByteArray<TestCoseHeader>(hex("a1 01 190400"))
            }
        }
        "algorithm out of Int range is rejected" {
            // -7 + 2^32 would wrap to -7 with decodeInt
            shouldThrow<SerializationException> {
                coseCompliantSerializer.decodeFromByteArray<TestCoseHeader>(hex("a1 01 1afffffff9"))
            }
            coseCompliantSerializer.decodeFromByteArray<TestCoseHeader>(hex("a1 01 26")).algorithm shouldBe
                    CoseAlgorithm.Signature.ES256
        }
    }

    "x5chain" - {
        "single byte string" {
            coseCompliantSerializer.decodeFromByteArray<TestCoseHeader>(hex("a1 1821 420102")).certificateChain!!
                .encoded.map { it.toList() } shouldBe listOf(listOf<Byte>(1, 2))
        }
        "array of byte strings" {
            coseCompliantSerializer.decodeFromByteArray<TestCoseHeader>(hex("a2 1821 82 420102 4103 04 4131")).run {
                certificateChain!!.encoded.map { it.toList() } shouldBe listOf(listOf<Byte>(1, 2), listOf<Byte>(3))
                keyId shouldBe byteArrayOf(0x31)
            }
        }
        "neither is rejected" {
            shouldThrow<SerializationException> {
                coseCompliantSerializer.decodeFromByteArray<TestCoseHeader>(hex("a1 1821 01"))
            }
        }
        "a map is rejected by its item type with a SerializationException" {
            val _ = shouldThrow<SerializationException> {
                coseCompliantSerializer.decodeFromByteArray<TestCoseHeader>(hex("a1 1821 a1 01 02"))
            }.message shouldContain "found MAP"
        }
        "an empty array is rejected with a SerializationException" {
            shouldThrow<SerializationException> {
                coseCompliantSerializer.decodeFromByteArray<TestCoseHeader>(hex("a1 1821 80"))
            }
        }
        "an empty chain cannot be constructed, so it never reaches the encoder" {
            shouldThrow<IllegalArgumentException> { CertificateChainBytes(emptyList<ByteArray>()) }
        }
        "a plain Cbor still decodes a single byte string" {
            @OptIn(SignumInternals::class) structuredCose.cbor.decodeFromByteArray<TestCoseHeader>(hex("a2 1821 420102 04 4131")).run {
                certificateChain!!.encoded.map { it.toList() } shouldBe listOf(listOf<Byte>(1, 2))
                keyId shouldBe byteArrayOf(0x31)
            }
        }
        "a plain Cbor still decodes an array of byte strings" {
            @OptIn(SignumInternals::class) structuredCose.cbor.decodeFromByteArray<TestCoseHeader>(hex("a2 1821 82 420102 4103 04 4131")).run {
                certificateChain!!.encoded.map { it.toList() } shouldBe listOf(listOf<Byte>(1, 2), listOf<Byte>(3))
                keyId shouldBe byteArrayOf(0x31)
            }
        }
    }

    "CoseKey" - {
        val x = "E70CCC36827593AC6E8D0A4083C8EF09C0FCDA064B18E2A3D083AA5FB1B3DADB"
        val y = "3A1F97A09D54F18BD906405448E6FE7FAB9963866A9DD69286D09C0EC7C3621F"

        "curve before key type, uncompressed" {
            // {-1: 1, 1: 2, -2: x, -3: y}
            val key = coseCompliantSerializer.decodeFromByteArray<CoseKey>(hex("a4 20 01 01 02 21 5820 $x 22 5820 $y"))
            key.type shouldBe CoseKeyType.EC2
            key.keyParams.shouldBeInstanceOf<CoseKeyParams.EcYByteArrayParams>().run {
                curve shouldBe CoseEllipticCurve.P256
                this.y shouldBe hex(y)
            }
        }

        "curve before key type, compressed" {
            // {-1: 1, 1: 2, -2: x, -3: true}
            val key = coseCompliantSerializer.decodeFromByteArray<CoseKey>(hex("a4 20 01 01 02 21 5820 $x 22 f5"))
            key.keyParams.shouldBeInstanceOf<CoseKeyParams.EcYBoolParams>().run {
                curve shouldBe CoseEllipticCurve.P256
                this.y shouldBe true
            }
        }

        "symmetric key before key type" {
            // {-1: h'0102...', 1: 4}
            val k = "000102030405060708090a0b0c0d0e0f"
            val key = coseCompliantSerializer.decodeFromByteArray<CoseKey>(hex("a2 20 50 $k 01 04"))
            key.type shouldBe CoseKeyType.SYMMETRIC
            key.keyParams.shouldBeInstanceOf<CoseKeyParams.SymmKeyParams>().k shouldBe hex(k)
        }
    }
}
