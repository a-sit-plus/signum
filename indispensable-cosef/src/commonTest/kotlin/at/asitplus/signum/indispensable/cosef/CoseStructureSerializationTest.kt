@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.cosef.legacy.CoseHeader as FixtureHeader
import at.asitplus.signum.indispensable.sign.RsaSignature
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.assertions.withClue
import io.kotest.matchers.shouldBe
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.encodeToByteArray

val CoseStructureSerializationTest by matrixSuite {
    "Raw decoding needs neither the protected model nor the payload serializer" {
        // Protected bytes deliberately are not a CBOR map; raw decoding leaves them uninterpreted.
        val input = "844101A04040".hexBytes()
        val raw = CoseSign1.Raw(input)
        raw.plainProtectedHeader.hex() shouldBe "01"
        coseCompliantSerializer.encodeToByteArray(raw) shouldBe input
        shouldThrowAny { raw.typed<FixtureHeader, ByteArray>() }
    }

    "Both empty protected encodings survive typed serialization" {
        for (protected in listOf("40", "41A0")) {
            val input = "84${protected}A1013901004040".hexBytes()
            val typed = CoseSign1<FixtureHeader, ByteArray>(input)
            typed.payload shouldBe byteArrayOf()
            typed.isDetached shouldBe false
            coseCompliantSerializer.encodeToByteArray(typed) shouldBe input
            val mac = CoseMac0<FixtureHeader, ByteArray>(input)
            coseCompliantSerializer.encodeToByteArray(mac) shouldBe input
        }
    }

    "Detached payloads remain null and require externally supplied bytes" {
        val bytes = "8440A101390100F640".hexBytes()
        val sign = CoseSign1<FixtureHeader, ByteArray>(bytes)
        val mac = CoseMac0<FixtureHeader, ByteArray>(bytes)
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
            val typed = CoseSign1<FixtureHeader, ByteArray>(input)
            typed.raw.plainProtectedHeader shouldBe header
            typed.signatureInput() shouldBe COSE.sign1StructureInput(header, payload = byteArrayOf(1, 2, 3))
            coseCompliantSerializer.encodeToByteArray(typed) shouldBe input
        }
    }

    "Typed serializers compose when nested" {
        val input = "8445A101390100A0404101".hexBytes()
        val sign = CoseSign1<FixtureHeader, ByteArray>(input)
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
        val typed = raw.typed<FixtureHeader, ByteArray>()
        typed.unprotectedLabels shouldBe setOf(CoseHeaderLabel.Numeric(-65537), CoseHeaderLabel.Text("p"))
        typed.encodeToByteArray() shouldBe input
        // an outer COSE_Sign1 tag is accepted, and not written back
        CoseSign1.Raw("D2".hexBytes() + input).encodeToByteArray() shouldBe input
        shouldThrowAny { CoseSign1.Raw("D1".hexBytes() + input) }
        shouldThrowAny { CoseSign1.Raw(input + byteArrayOf(0)) }
    }

    "Embedded in another serializable class, unprotected parameters are rebuilt structurally" {
        val input = ("8443A10126A23A00010000C1016170190018" + "40420102").hexBytes()
        val nested = NestedCose(CoseSign1<FixtureHeader, ByteArray>(input))
        val decoded = coseCompliantSerializer.decodeFromByteArray(NestedCose.serializer(), coseCompliantSerializer.encodeToByteArray(nested))
        // the tag is lost and the integer is written in its preferred encoding; protected header and payload are exact
        decoded.sign.raw.unprotectedHeader.encoded.hex() shouldBe "A23A00010000016170" + "1818"
        decoded.sign.raw.plainProtectedHeader.hex() shouldBe "A10126"
        decoded.sign.signatureInput() shouldBe nested.sign.signatureInput()
        // every kind of data item survives structurally
        val rich = "8440A9" + "01" + "26" + "20" + "3901FF" + "21" + "4102" + "22" + "6178" + "23" + "82010A" +
                "24" + "A161616162" + "25" + "F5" + "26" + "F6" + "27" + "FB3FF8000000000000" + "404101"
        val richRaw = CoseSign1.Raw(rich.hexBytes())
        val richDecoded = coseCompliantSerializer.decodeFromByteArray(CoseSign1RawSerializer, coseCompliantSerializer.encodeToByteArray(CoseSign1RawSerializer, richRaw))
        richDecoded shouldBe richRaw
    }

    "Inline decoding preserves or explicitly rejects an unsigned header value beyond Long.MAX_VALUE" {
        val serializer = ListSerializer(CoseSign1RawSerializer)
        // Encode the input directly. 81 wraps one Sign1 in an outer array and 1903E8 is header label 1000.
        // The Sign1 has an empty protected header, one unprotected parameter, an empty payload and an empty signature.
        val signedLimit = "818440A11903E81B7FFFFFFFFFFFFFFF4040".hexToByteArray()
        val control = coseCompliantSerializer.decodeFromByteArray(serializer, signedLimit).single()
        control.unprotectedHeader[1000L]?.long() shouldBe Long.MAX_VALUE

        // RFC 8949, Section 3.1 defines 1BFFFFFFFFFFFFFFFF as the unsigned integer 2^64 - 1.
        val unsignedValue = "1BFFFFFFFFFFFFFFFF"
        val sign1 = "8440A11903E8${unsignedValue}4040".hexToByteArray()
        CoseSign1.Raw(sign1).unprotectedHeader[1000L]?.encoded?.hex() shouldBe unsignedValue

        val decoded = try {
            coseCompliantSerializer.decodeFromByteArray(serializer, byteArrayOf(0x81.toByte()) + sign1)
        } catch (_: SerializationException) {
            // An explicit decoding error is acceptable when the inline decoder cannot represent the value.
            null
        }
        decoded?.let {
            withClue("Inline decoding must preserve the unsigned CBOR value of header label 1000") {
                it.single().unprotectedHeader[1000L]?.encoded?.hex() shouldBe unsignedValue
            }
        }
    }

    "COSE_Sign has a list of three-element signatures and a distinct signing structure" {
        val bytes = "8440A040818340A040".hexBytes()
        val raw = CoseSign.Raw(bytes)
        shouldThrowAny { raw.typed<FixtureHeader, FixtureHeader, ByteArray>() }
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
            "8440A10139010040818340A043626172",
            "8440A040818345A101390100A043626172",
            "8440A040818340A10139010043626172",
        )) {
            val decoded = CoseSign.Raw(wire.hexBytes()).typed<FixtureHeader, FixtureHeader, ByteArray>()
            decoded.signatures[0] shouldBe RsaSignature("bar".encodeToByteArray())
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
            shouldThrowAny { raw.typed<FixtureHeader, ByteArray>() }
        }
        // Generic ES256 has no required curve; ESP256 requires a P-256 signature length.
        val generic = CoseSign1<FixtureHeader, ByteArray>("8443A10126A040420102".hexBytes())
        (generic.signature === generic.signature) shouldBe true
        val widened: CoseSign1<CoseHeader, Any?> = generic
        widened.payload shouldBe byteArrayOf()
        val multi = "8440A040828345A101390100A041018343A10128A0420102".hexBytes()
        val raw = CoseSign.Raw(multi)
        coseCompliantSerializer.encodeToByteArray(raw) shouldBe multi
        shouldThrowAny { raw.typed<FixtureHeader, FixtureHeader, ByteArray>() }
    }
}

@Serializable
private data class NestedCose(val sign: CoseSign1<FixtureHeader, ByteArray>)
