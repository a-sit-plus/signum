@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.sign.RsaSignature
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.assertions.withClue
import io.kotest.matchers.shouldBe
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.encodeToByteArray

/** A malformed `COSE_Sign1`. */
private class MalformedSign1(val name: String, val hex: String)

private val malformedSign1 = listOf(
    MalformedSign1("a tagged protected header, [1(h'A10126'), {}, nil, h'00']", "84C143A10126A0F64100"),
    MalformedSign1("a tagged signature, [h'A10126', {}, nil, 1(h'00')]", "8443A10126A0F6C14100"),
    MalformedSign1("the tag of COSE_Mac0, 17([h'A10126', {}, nil, h'00'])", "D18443A10126A0F64100"),
    MalformedSign1("five elements, [h'A10126', {}, nil, h'00', 0]", "8543A10126A0F6410000"),
    MalformedSign1("three elements, [h'A10126', {}, nil]", "8343A10126A0F6"),
    MalformedSign1("a map instead of an array, {1: h'00'}", "A1014100"),
    MalformedSign1("an unprotected header that is no map, [h'A10126', [], nil, h'00']", "8443A1012680F64100"),
)

val CoseStructureSerializationTest by matrixSuite {
    data("malformed COSE_Sign1 messages", malformedSign1, nameFn = { it.name }) - { message ->
        val bytes = message.hex.hexBytes()

        "are rejected by Raw(bytes)" {
            shouldThrow<SerializationException> { CoseSign1.Raw(bytes) }
        }

        "are rejected by the serializer under coseCompliantSerializer, like Raw(bytes)" {
            shouldThrow<SerializationException> { coseCompliantSerializer.decodeFromByteArray(CoseSign1.Raw.serializer(), bytes) }
        }
    }

    "Raw decoding needs neither the protected model nor the payload serializer" {
        // Protected bytes deliberately are not a CBOR map; raw decoding leaves them uninterpreted.
        val input = "844101A04040".hexBytes()
        val raw = CoseSign1.Raw(input)
        raw.plainProtectedHeader.hex() shouldBe "01"
        coseCompliantSerializer.encodeToByteArray(raw) shouldBe input
        shouldThrowAny { raw.typed<TestCoseHeader, ByteArray>() }
    }

    "Both empty protected encodings survive typed serialization" {
        for (protected in listOf("40", "41A0")) {
            val input = "84${protected}A1013901004040".hexBytes()
            val typed = CoseSign1<TestCoseHeader, ByteArray>(input)
            typed.payload shouldBe byteArrayOf()
            typed.isDetached shouldBe false
            coseCompliantSerializer.encodeToByteArray(typed) shouldBe input
            val mac = CoseMac0<TestCoseHeader, ByteArray>(input)
            coseCompliantSerializer.encodeToByteArray(mac) shouldBe input
        }
    }

    "Detached payloads remain null and require externally supplied bytes" {
        val bytes = "8440A101390100F640".hexBytes()
        val sign = CoseSign1<TestCoseHeader, ByteArray>(bytes)
        val mac = CoseMac0<TestCoseHeader, ByteArray>(bytes)
        sign.isDetached shouldBe true
        sign.payload shouldBe null
        shouldThrowAny { sign.signatureInput() }
        shouldThrowAny { mac.macInput() }
        sign.signatureInput(detachedPayload = byteArrayOf()).hex() shouldBe "846A5369676E617475726531404040"
        mac.macInput(detachedPayload = byteArrayOf()).hex() shouldBe "84644D414330404040"
        coseCompliantSerializer.encodeToByteArray(sign) shouldBe bytes
        shouldThrowAny { CoseSign1.Raw("8440A04040".hexBytes()).signatureInput(detachedPayload = byteArrayOf()) }
    }

    "Reordered and nonpreferred protected representations stay authoritative" {
        for (protected in listOf("A210617401390100", "A2181061781801390100")) {
            val header = protected.hexBytes()
            val input = byteArrayOf(0x84.toByte(), (0x40 + header.size).toByte()) + header + "A04301020343626172".hexBytes()
            val typed = CoseSign1<TestCoseHeader, ByteArray>(input)
            typed.raw.plainProtectedHeader shouldBe header
            typed.signatureInput() shouldBe COSE.sign1StructureInput(header, payload = byteArrayOf(1, 2, 3))
            coseCompliantSerializer.encodeToByteArray(typed) shouldBe input
        }
    }

    "Typed serializers compose when nested" {
        val input = "8445A101390100A0404101".hexBytes()
        val sign = CoseSign1<TestCoseHeader, ByteArray>(input)
        val nested = NestedCose(sign)
        val bytes = coseCompliantSerializer.encodeToByteArray(nested)
        val decoded = coseCompliantSerializer.decodeFromByteArray(NestedCose.serializer(), bytes)
        coseCompliantSerializer.encodeToByteArray(decoded.sign) shouldBe input
    }

    "Unknown and tagged unprotected parameters are kept byte-exactly at the top level" {
        // {-65537: 1(1), "p": 24 (non-preferred two-byte encoding)}
        val input = ("8443A10126A23A00010000C1016170190018" + "40420102").hexBytes()
        val raw = CoseSign1.Raw(input)
        raw.plainProtectedHeader.hex() shouldBe "A10126"
        raw.unprotectedHeader.encoded.hex() shouldBe "A23A00010000C1016170190018"
        raw.encodeToByteArray() shouldBe input
        val typed = raw.typed<TestCoseHeader, ByteArray>()
        typed.unprotectedLabels shouldBe setOf(CoseIdentifier.Numeric(-65537), CoseIdentifier.Text("p"))
        typed.encodeToByteArray() shouldBe input
        // an outer COSE_Sign1 tag is accepted, and written only when asked for
        CoseSign1.Raw("D2".hexBytes() + input) shouldBe raw
        CoseSign1.Raw("D2".hexBytes() + input).encodeToByteArray() shouldBe input
        CoseSign1.Raw("D2".hexBytes() + input).encodeToByteArray(tagged = true) shouldBe "D2".hexBytes() + input
        shouldThrowAny { CoseSign1.Raw("D1".hexBytes() + input) }
        shouldThrowAny { CoseSign1.Raw(input + byteArrayOf(0)) }
    }

    "Embedded in another serializable class, unprotected parameters are kept byte-exactly" {
        val input = ("8443A10126A23A00010000C1016170190018" + "40420102").hexBytes()
        val nested = NestedCose(CoseSign1<TestCoseHeader, ByteArray>(input))
        val encoded = coseCompliantSerializer.encodeToByteArray(nested)
        // {"sign": <input>}: the unprotected tag and the non-preferred integer are written back unchanged
        encoded shouldBe "A1647369676E".hexBytes() + input
        val decoded = coseCompliantSerializer.decodeFromByteArray(NestedCose.serializer(), encoded)
        decoded.sign.raw.unprotectedHeader.encoded.hex() shouldBe "A23A00010000C1016170190018"
        decoded.sign.raw.plainProtectedHeader.hex() shouldBe "A10126"
        coseCompliantSerializer.encodeToByteArray(decoded) shouldBe encoded
        decoded.sign.signatureInput() shouldBe nested.sign.signatureInput()
        // every kind of data item survives
        val rich = "8440A9" + "01" + "26" + "20" + "3901FF" + "21" + "4102" + "22" + "6178" + "23" + "82010A" +
                "24" + "A161616162" + "25" + "F5" + "26" + "F6" + "27" + "FB3FF8000000000000" + "404101"
        val richRaw = CoseSign1.Raw(rich.hexBytes())
        val richDecoded = coseCompliantSerializer.decodeFromByteArray(CoseSign1RawSerializer, coseCompliantSerializer.encodeToByteArray(CoseSign1RawSerializer, richRaw))
        richDecoded shouldBe richRaw
    }

    "Inline decoding and encoding preserve unsigned header values through ULong.MAX_VALUE" {
        val serializer = ListSerializer(CoseSign1RawSerializer)
        // Encode the input directly. 81 wraps one Sign1 in an outer array and 1903E8 is header label 1000.
        // The Sign1 has an empty protected header, one unprotected parameter, an empty payload and an empty signature.
        val signedLimit = "818440A11903E81B7FFFFFFFFFFFFFFF4040".hexToByteArray()
        val control = coseCompliantSerializer.decodeFromByteArray(serializer, signedLimit).single()
        control.unprotectedHeader[1000L]?.long() shouldBe Long.MAX_VALUE

        // The major-type-0 encodings of Long.MAX_VALUE + 1 and ULong.MAX_VALUE (RFC 8949, Section 3.1).
        for (unsignedValue in listOf("1B8000000000000000", "1BFFFFFFFFFFFFFFFF")) {
            val sign1 = "8440A11903E8${unsignedValue}4040".hexToByteArray()
            CoseSign1.Raw(sign1).unprotectedHeader[1000L]?.encoded?.hex() shouldBe unsignedValue
            val inline = byteArrayOf(0x81.toByte()) + sign1
            val decoded = coseCompliantSerializer.decodeFromByteArray(serializer, inline)
            withClue("Inline decoding must preserve $unsignedValue at header label 1000") {
                decoded.single().unprotectedHeader[1000L]?.encoded?.hex() shouldBe unsignedValue
            }
            coseCompliantSerializer.encodeToByteArray(serializer, decoded) shouldBe inline
        }
    }

    "COSE_Sign has a list of three-element signatures and a distinct signing structure" {
        val bytes = "8440A040818340A040".hexBytes()
        val raw = CoseSign.Raw(bytes)
        shouldThrowAny { raw.typed<TestCoseHeader, TestCoseHeader, ByteArray>() }
        raw.signatures.size shouldBe 1
        raw.signatureInput(0).hex() shouldBe "85695369676E617475726540404040"
        coseCompliantSerializer.encodeToByteArray(raw) shouldBe bytes
        shouldThrowAny { CoseSign1.Raw(bytes) }
        shouldThrowAny { CoseSign.Raw("8440A04080".hexBytes()) }
        val detached = CoseSign.Raw("8440A0F6818340A040".hexBytes())
        shouldThrowAny { detached.signatureInput(0) }
        detached.signatureInput(0, detachedPayload = byteArrayOf()) shouldBe raw.signatureInput(0)
        for (wire in listOf(
            "8445A101390100A040818340A043626172",
            "8440A040818345A101390100A043626172",
            "8440A040818340A10139010043626172",
        )) {
            val decoded = CoseSign.Raw(wire.hexBytes()).typed<TestCoseHeader, TestCoseHeader, ByteArray>()
            decoded.signatures[0] shouldBe RsaSignature("bar".encodeToByteArray())
        }
        // an algorithm in the body's unprotected bucket is covered by no signature, so it is never used
        shouldThrowAny {
            CoseSign.Raw("8440A10139010040818340A043626172".hexBytes()).typed<TestCoseHeader, TestCoseHeader, ByteArray>()
        }
    }

    "Legacy tag 24 payload policy and direct payload decoding stay compatible" {
        val payload = DataClass("alice")
        val bytes = encodePayload(payload, DataClass.serializer())
        bytes.take(2).toByteArray().hex() shouldBe "D818"
        bytes.toTypedPayload(DataClass.serializer()) shouldBe payload
        coseCompliantSerializer.encodeToByteArray(payload).toTypedPayload(DataClass.serializer()) shouldBe payload
    }

    "Typed signatures fail eagerly while raw signatures stay opaque" {
        for (hex in listOf("8440A04040", "8443A10128A040420102")) {
            val bytes = hex.hexBytes()
            val raw = CoseSign1.Raw(bytes)
            coseCompliantSerializer.encodeToByteArray(raw) shouldBe bytes
            shouldThrowAny { raw.typed<TestCoseHeader, ByteArray>() }
        }
        // Generic ES256 has no required curve; ESP256 requires a P-256 signature length.
        val generic = CoseSign1<TestCoseHeader, ByteArray>("8443A10126A040420102".hexBytes())
        (generic.signature === generic.signature) shouldBe true
        val widened: CoseSign1<CoseHeader, Any?> = generic
        widened.payload shouldBe byteArrayOf()
        val multi = "8440A040828345A101390100A041018343A10128A0420102".hexBytes()
        val raw = CoseSign.Raw(multi)
        coseCompliantSerializer.encodeToByteArray(raw) shouldBe multi
        shouldThrowAny { raw.typed<TestCoseHeader, TestCoseHeader, ByteArray>() }
    }
}

@Serializable
private data class NestedCose(val sign: CoseSign1<TestCoseHeader, ByteArray>)
