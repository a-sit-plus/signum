package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.legacy.CoseHeader
import at.asitplus.signum.indispensable.cosef.legacy.CoseMac
import at.asitplus.signum.indispensable.cosef.legacy.CoseSigned
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.sign.RsaSignature
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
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

        "CoseSigned<CborRaw> round-trips byte-exact" {
            val cose = CoseSigned.create(
                protectedHeader = CoseHeader(algorithm = CoseAlgorithm.Signature.RS256),
                payload = rawPayload,
                signature = RsaSignature("bar".encodeToByteArray()),
                payloadSerializer = CborRaw.ByteStringSerializer,
            )
            // used verbatim, without tag 24
            cose.wireFormat.payload shouldBe rawPayload.encoded
            val serialized = cose.serialize(CborRaw.ByteStringSerializer)
            val decoded = CoseSigned.deserialize(CborRaw.ByteStringSerializer, serialized)
            decoded.payload shouldBe rawPayload
            decoded.payload!!.encoded shouldBe rawPayload.encoded
            decoded shouldBe cose
            decoded.serialize(CborRaw.ByteStringSerializer) shouldBe serialized
            decoded.prepareCoseSignatureInput() shouldBe cose.prepareCoseSignatureInput()
            CoseSigned.prepare(
                protectedHeader = cose.protectedHeader,
                payload = rawPayload,
                payloadSerializer = CborRaw.ByteStringSerializer,
            ).payload shouldBe rawPayload.encoded
        }

        "CoseMac<CborRaw> round-trips byte-exact" {
            val cose = CoseMac.create(
                protectedHeader = CoseHeader(algorithm = CoseAlgorithm.MAC.HS256),
                payload = rawPayload,
                tag = byteArrayOf(1, 2, 3),
                payloadSerializer = CborRaw.ByteStringSerializer,
            )
            cose.wireFormat.payload shouldBe rawPayload.encoded
            val serialized = cose.serialize(CborRaw.ByteStringSerializer)
            val decoded = CoseMac.deserialize(CborRaw.ByteStringSerializer, serialized)
            decoded.payload!!.encoded shouldBe rawPayload.encoded
            decoded.serialize(CborRaw.ByteStringSerializer) shouldBe serialized
        }

        "tag 24 payload as CborRaw keeps the tag" {
            val input = "8445A101390100A05822D818581EA167636F6E74656E7474546869732069732074686520636F6E74656E742E43626172"
            val cose = CoseSigned.deserialize(CborRaw.ByteStringSerializer, hex(input))
            cose.payload.shouldNotBeNull().tags shouldBe listOf(24uL)
            cose.payload!!.unwrapEmbedded().decodeAs(DataClass.serializer()) shouldBe DataClass("This is the content.")
        }

        "typed payload: tag 24 and plain both decode" {
            val dataClass = DataClass("This is the content.")
            val plain = coseCompliantSerializer.encodeToByteArray(dataClass)
            val embedded = hex("d818") + coseCompliantSerializer.encodeToByteArray(ByteArraySerializer(), plain)
            listOf(plain, embedded).forEach { payload ->
                val input = hex("8443A10105A0") + coseCompliantSerializer.encodeToByteArray(ByteArraySerializer(), payload) + hex("40")
                val cose = CoseMac.deserialize(DataClass.serializer(), input)
                cose.payload shouldBe dataClass
                cose.wireFormat.payload shouldBe payload
                cose.serialize(DataClass.serializer()) shouldBe input
            }
        }

        "typed payload: untagged byte string is not unwrapped" {
            val plain = coseCompliantSerializer.encodeToByteArray(DataClass("x"))
            val untaggedBstr = coseCompliantSerializer.encodeToByteArray(ByteArraySerializer(), plain)
            val input = hex("8443A10105A0") + coseCompliantSerializer.encodeToByteArray(ByteArraySerializer(), untaggedBstr) + hex("40")
            shouldThrow<SerializationException> { CoseMac.deserialize(DataClass.serializer(), input) }
        }

        "typed payload: trailing bytes are rejected" {
            val plain = coseCompliantSerializer.encodeToByteArray(DataClass("x")) + 0x00
            val input = hex("8443A10105A0") + coseCompliantSerializer.encodeToByteArray(ByteArraySerializer(), plain) + hex("40")
            shouldThrow<SerializationException> { CoseMac.deserialize(DataClass.serializer(), input) }
        }

        "nil and empty byte string are distinct" {
            val nil = CoseMac.deserialize(ByteArraySerializer(), hex("8443A10105A0F640"))
            nil.payload.shouldBeNull()
            nil.wireFormat.payload.shouldBeNull()

            val emptyInput = hex("8443A10105A04040")
            val empty = CoseMac.deserialize(ByteArraySerializer(), emptyInput)
            empty.payload.shouldNotBeNull().shouldBeEmpty()
            empty.wireFormat.payload.shouldNotBeNull().shouldBeEmpty()
            empty.serialize(ByteArraySerializer()) shouldBe emptyInput
            (empty == nil) shouldBe false

            val signedEmpty = CoseSigned.deserialize(ByteArraySerializer(), hex("8445A101390100A04043626172"))
            signedEmpty.payload.shouldNotBeNull().shouldBeEmpty()

            // zero bytes are no CBOR data item
            shouldThrow<SerializationException> { CoseMac.deserialize(DataClass.serializer(), emptyInput) }
            shouldThrow<SerializationException> { CoseMac.deserialize(CborRaw.ByteStringSerializer, emptyInput) }
            CoseMac.deserialize(DataClass.serializer(), hex("8443A10105A0F640")).payload.shouldBeNull()
        }
    }

    "Labels" - {
        val labels = ListSerializer(CoseHeaderLabel.serializer())

        "integer and text labels" {
            coseCompliantSerializer.decodeFromByteArray(labels, hex("85 01 20 6161 3a7fffffff 1a7fffffff")) shouldBe listOf(
                CoseHeaderLabel.Numeric(1),
                CoseHeaderLabel.Numeric(-1),
                CoseHeaderLabel.Text("a"),
                CoseHeaderLabel.Numeric(Int.MIN_VALUE),
                CoseHeaderLabel.Numeric(Int.MAX_VALUE),
            )
        }

        "labels out of Int range are rejected" - {
            mapOf(
                "2^31" to "1a80000000",
                "2^32-1" to "1affffffff",
                "2^32" to "1b0000000100000000",
                "-2^31-1" to "3a80000000",
                "-2^63" to "3b7fffffffffffffff",
            ).forEach { (name, label) ->
                name {
                    shouldThrow<SerializationException> {
                        coseCompliantSerializer.decodeFromByteArray(labels, hex("82 $label 6161"))
                    }
                }
            }
        }

        "crit with mixed labels, followed by further header parameters" {
            // {2: [1, "x", -2], 4: h'31'}
            val header = coseCompliantSerializer.decodeFromByteArray<CoseHeader>(hex("a2 02 83 01 6178 21 04 4131"))
            header.criticalHeaders shouldBe listOf(
                CoseHeaderLabel.Numeric(1),
                CoseHeaderLabel.Text("x"),
                CoseHeaderLabel.Numeric(-2),
            )
            header.kid shouldBe byteArrayOf(0x31)
        }

        "crit with label out of Int range is rejected" {
            shouldThrow<SerializationException> {
                coseCompliantSerializer.decodeFromByteArray<CoseHeader>(hex("a2 02 82 1a80000000 6178 04 4131"))
            }
        }

        "content type out of Int range is rejected" {
            coseCompliantSerializer.decodeFromByteArray<CoseHeader>(hex("a1 03 192710")).contentType shouldBe
                    CoseContentType.ContentFormat(10000)
            coseCompliantSerializer.decodeFromByteArray<CoseHeader>(hex("a1 03 6a746578742f706c61696e")).contentType shouldBe
                    CoseContentType.MediaType("text/plain")
            shouldThrow<SerializationException> {
                coseCompliantSerializer.decodeFromByteArray<CoseHeader>(hex("a1 03 1affffffff"))
            }
        }
    }

    "Algorithms" - {
        "unknown algorithm is rejected cleanly" {
            shouldThrow<SerializationException> {
                coseCompliantSerializer.decodeFromByteArray<CoseHeader>(hex("a1 01 190400"))
            }
        }
        "algorithm out of Int range is rejected" {
            // -7 + 2^32 would wrap to -7 with decodeInt
            shouldThrow<SerializationException> {
                coseCompliantSerializer.decodeFromByteArray<CoseHeader>(hex("a1 01 1afffffff9"))
            }
            coseCompliantSerializer.decodeFromByteArray<CoseHeader>(hex("a1 01 26")).algorithm shouldBe
                    CoseAlgorithm.Signature.ES256
        }
    }

    "x5chain" - {
        "single byte string" {
            coseCompliantSerializer.decodeFromByteArray<CoseHeader>(hex("a1 1821 420102")).certificateChain!!
                .map { it.toList() } shouldBe listOf(listOf<Byte>(1, 2))
        }
        "array of byte strings" {
            coseCompliantSerializer.decodeFromByteArray<CoseHeader>(hex("a2 1821 82 420102 4103 04 4131")).run {
                certificateChain!!.map { it.toList() } shouldBe listOf(listOf<Byte>(1, 2), listOf<Byte>(3))
                kid shouldBe byteArrayOf(0x31)
            }
        }
        "neither is rejected" {
            shouldThrow<SerializationException> {
                coseCompliantSerializer.decodeFromByteArray<CoseHeader>(hex("a1 1821 01"))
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
