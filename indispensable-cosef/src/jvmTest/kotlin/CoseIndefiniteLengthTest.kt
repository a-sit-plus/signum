import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseContentType
import at.asitplus.signum.indispensable.cosef.typed
import at.asitplus.signum.indispensable.cosef.CoseMac0
import at.asitplus.signum.indispensable.cosef.CoseSign
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.coseBytes
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.cosef.io.structuredCose
import at.asitplus.signum.indispensable.cosef.TestCoseHeader
import at.asitplus.signum.indispensable.getJCASignatureInstance
import at.asitplus.signum.indispensable.jcaSignatureBytes
import at.asitplus.signum.indispensable.parseJCASignature
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.assertions.throwables.shouldThrow
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.cbor.ValueTags
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.random.Random

// COSE messages with indefinite-length arrays and maps and chunked byte strings (RFC 8949, Section 3.2) wherever a
// sender may use them: RFC 9052, Section 9 requires definite lengths only for the authentication structures, which
// Signum builds itself. The comment above each value is its diagnostic notation (RFC 8949, Section 8).

/** Joins hex segments (spaces inside a segment are ignored) into the bytes they spell. */
private fun cbor(vararg segments: String): ByteArray = segments.joinToString("").replace(" ", "").hexToByteArray()

/** A definite-length byte string, for contents shorter than 256 bytes. */
private fun ByteArray.bstr(): ByteArray = when {
    size < 24 -> byteArrayOf((0x40 + size).toByte())
    else -> byteArrayOf(0x58, size.toByte())
} + this

/** An indefinite-length byte string of this content, split into chunks at [cuts]. */
private fun ByteArray.chunkedBstr(vararg cuts: Int): ByteArray {
    val bounds = listOf(0) + cuts.toList() + size
    return bounds.zipWithNext { from, to -> copyOfRange(from, to).bstr() }
        .fold(byteArrayOf(0x5F)) { result, chunk -> result + chunk } + byteArrayOf(0xFF.toByte())
}

private fun es256(privateKey: PrivateKey, toBeSigned: ByteArray): ByteArray =
    CoseAlgorithm.Signature.ES256.algorithm.getJCASignatureInstance().run {
        initSign(privateKey)
        update(toBeSigned)
        (CoseAlgorithm.Signature.ES256.algorithm.parseJCASignature(sign()) as EcdsaSignature.IndefiniteLength)
            .withCurve(ECCurve.SECP_256_R_1).coseBytes
    }

private fun verifiesEs256(publicKey: PublicKey, toBeSigned: ByteArray, signature: EcdsaSignature): Boolean =
    CoseAlgorithm.Signature.ES256.algorithm.getJCASignatureInstance().run {
        initVerify(publicKey)
        update(toBeSigned)
        verify(signature.jcaSignatureBytes)
    }

private fun hmacSha256(key: ByteArray, input: ByteArray): ByteArray =
    Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(input)

private fun CoseSign1<TestCoseHeader, *>.verifies(publicKey: PublicKey): Boolean =
    verifiesEs256(publicKey, signatureInput(), signature as EcdsaSignature)

private fun CoseSign<TestCoseHeader, TestCoseHeader, *>.verifies(publicKey: PublicKey): Boolean =
    verifiesEs256(publicKey, signatureInput(0), signatures[0] as EcdsaSignature)

/** A received COSE_Sign1 embedded in another serializable class. */
@Serializable
private class Forwarded(val note: String, val message: CoseSign1.Raw)

/** A COSE_Sign1 in a field whose schema requires tag 18. */
@Serializable
private class ForwardedTagged(@ValueTags(18u) val message: CoseSign1.Raw)

val CoseIndefiniteLengthTest by matrixSuite {

    val keyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        .generateKeyPair()
    val payload = Random.nextBytes(32)

    // {_ 1: -7, 16: (_ "application/", "test")}, i.e. ES256 and a chunked content type, in an indefinite-length map
    val protectedEs256 = cbor("BF 0126 10 7F 6C", "application/".encodeToByteArray().toHexString(), "64") +
            "test".encodeToByteArray() + cbor("FF FF")
    // {_ 4: (_ h'6B6579', h'2D3131')}, i.e. the key ID "key-11" in two chunks
    val unprotectedKid = cbor("BF 04 5F 436B6579 432D3131 FF FF")

    "a COSE_Sign1 with indefinite lengths" - {
        val sigStructure = cbor("846A") + "Signature1".encodeToByteArray() +
                protectedEs256.bstr() + byteArrayOf().bstr() + payload.bstr()
        val signature = es256(keyPair.private, sigStructure)
        // 18([_ (_ h'<protected>'), {_ 4: …}, (_ h'<payload>'), (_ h'<signature>')])
        val input = cbor("D2 9F") + protectedEs256.chunkedBstr(1, 4) + unprotectedKid + payload.chunkedBstr(10) +
                signature.chunkedBstr(32) + cbor("FF")
        val untagged = input.copyOfRange(1, input.size)
        // [h'<protected>', {_ 4: …}, h'<payload>', h'<signature>']: the parts, the outer array with a definite length
        val reencoded = cbor("84") + protectedEs256.bstr() + unprotectedKid + payload.bstr() + signature.bstr()
        val cose = CoseSign1<TestCoseHeader, ByteArray>(input)
        val serializer = CoseSign1.serializer(TestCoseHeader.serializer(), ByteArraySerializer())

        "decodes its header" {
            cose.header shouldBe TestCoseHeader(
                algorithm = CoseAlgorithm.Signature.ES256,
                type = CoseContentType.MediaType("application/test"),
                keyId = "key-11".encodeToByteArray(),
            )
        }

        "decodes the joined content of its chunked payload" {
            cose.payload shouldBe payload
        }

        "authenticates the joined content of its chunked protected header" {
            cose.signatureInput() shouldBe sigStructure
        }

        "verifies" {
            cose.verifies(keyPair.public) shouldBe true
        }

        "keeps its indefinite-length unprotected header byte-exact" {
            cose.raw.unprotectedHeader.encoded shouldBe unprotectedKid
        }

        "re-encodes its parts unchanged, with definite lengths and untagged" {
            cose.encodeToByteArray() shouldBe reencoded
        }

        "re-encodes with its tag when asked for" {
            cose.encodeToByteArray(tagged = true) shouldBe cbor("D2") + reencoded
        }

        "re-encodes to an equal message" {
            CoseSign1<TestCoseHeader, ByteArray>(cose.encodeToByteArray()) shouldBe cose
        }

        "is written untagged by its serializer" {
            coseCompliantSerializer.encodeToByteArray(serializer, cose) shouldBe reencoded
        }

        "decodes through coseCompliantSerializer to the message parsed directly" {
            coseCompliantSerializer.decodeFromByteArray(serializer, input) shouldBe cose
        }

        "embedded in another class" - {
            val forwarded = Forwarded("fwd", cose.raw)
            val encoded = coseCompliantSerializer.encodeToByteArray(Forwarded.serializer(), forwarded)

            "is written as its own encoding" {
                // {"note": "fwd", "message": <the re-encoded message>}
                encoded shouldBe cbor("A2 646E6F7465 63667764 676D657373616765") + reencoded
            }

            "decodes to an equal message" {
                coseCompliantSerializer.decodeFromByteArray(Forwarded.serializer(), encoded).message shouldBe cose.raw
            }
        }

        "in a field with @ValueTags(18u)" - {
            // {"message": 18(<the re-encoded message>)}
            val expected = cbor("A1 676D657373616765 D2") + reencoded

            "is written with tag 18, once, when it was received tagged" {
                coseCompliantSerializer.encodeToByteArray(ForwardedTagged.serializer(), ForwardedTagged(cose.raw)) shouldBe
                        expected
            }

            "gets tag 18 when it was received untagged" {
                coseCompliantSerializer.encodeToByteArray(ForwardedTagged.serializer(), ForwardedTagged(CoseSign1.Raw(untagged))) shouldBe
                        expected
            }

            "decodes to an equal message" {
                coseCompliantSerializer.decodeFromByteArray(ForwardedTagged.serializer(), expected).message shouldBe cose.raw
            }

            "is written with tag 18, once, after decoding from such a field" {
                val decoded = coseCompliantSerializer.decodeFromByteArray(ForwardedTagged.serializer(), expected)
                coseCompliantSerializer.encodeToByteArray(ForwardedTagged.serializer(), decoded) shouldBe expected
            }
        }

        "is refused by the plain kotlinx Cbor on encoding, which names coseCompliantSerializer" {
            shouldThrow<SerializationException> { structuredCose.cbor.encodeToByteArray(serializer, cose) }
                .message shouldContain "coseCompliantSerializer"
        }

        "verifies again after re-encoding" {
            CoseSign1<TestCoseHeader, ByteArray>(cose.encodeToByteArray()).verifies(keyPair.public) shouldBe true
        }

        "is refused by the plain kotlinx Cbor on decoding, which names coseCompliantSerializer" {
            shouldThrow<SerializationException> { structuredCose.cbor.decodeFromByteArray(serializer, untagged) }
                .message shouldContain "coseCompliantSerializer"
        }
    }

    "a COSE_Mac0 with indefinite lengths" - {
        val key = Random.nextBytes(32)
        // {_ 1: 5}, i.e. HS256, in an indefinite-length map
        val protectedHs256 = cbor("BF 0105 FF")
        // {_ }
        val emptyUnprotected = cbor("BFFF")
        val macStructure = cbor("8464") + "MAC0".encodeToByteArray() +
                protectedHs256.bstr() + byteArrayOf().bstr() + payload.bstr()
        val tag = hmacSha256(key, macStructure)
        // 17([_ (_ h'BF01', h'05FF'), {_ }, (_ h'<payload>', h''), (_ h'<tag>')])
        val input = cbor("D1 9F") + protectedHs256.chunkedBstr(2) + emptyUnprotected + payload.chunkedBstr(32) +
                tag.chunkedBstr(16) + cbor("FF")
        // [h'BF0105FF', {_ }, h'<payload>', h'<tag>']: the parts, the outer array with a definite length
        val reencoded = cbor("84") + protectedHs256.bstr() + emptyUnprotected + payload.bstr() + tag.bstr()
        val cose = CoseMac0<TestCoseHeader, ByteArray>(input)
        val serializer = CoseMac0.serializer(TestCoseHeader.serializer(), ByteArraySerializer())

        "decodes its header" {
            cose.header shouldBe TestCoseHeader(algorithm = CoseAlgorithm.MAC.HS256)
        }

        "decodes the joined content of its chunked payload" {
            cose.payload shouldBe payload
        }

        "authenticates the joined content of its chunked protected header" {
            cose.macInput() shouldBe macStructure
        }

        "verifies" {
            hmacSha256(key, cose.macInput()) shouldBe cose.tag
        }

        "keeps its indefinite-length unprotected header byte-exact" {
            cose.raw.unprotectedHeader.encoded shouldBe emptyUnprotected
        }

        "re-encodes its parts unchanged, with definite lengths and untagged" {
            cose.encodeToByteArray() shouldBe reencoded
        }

        "re-encodes with its tag when asked for" {
            cose.encodeToByteArray(tagged = true) shouldBe cbor("D1") + reencoded
        }

        "re-encodes to an equal message" {
            CoseMac0<TestCoseHeader, ByteArray>(cose.encodeToByteArray()) shouldBe cose
        }

        "is written untagged by its serializer" {
            coseCompliantSerializer.encodeToByteArray(serializer, cose) shouldBe reencoded
        }

        "decodes through coseCompliantSerializer to the message parsed directly" {
            coseCompliantSerializer.decodeFromByteArray(serializer, input) shouldBe cose
        }

        "verifies again after re-encoding" {
            CoseMac0<TestCoseHeader, ByteArray>(cose.encodeToByteArray()).let { hmacSha256(key, it.macInput()) shouldBe it.tag }
        }
    }

    "a COSE_Sign with indefinite lengths" - {
        // {_ 16: (_ "application/", "test")}
        val bodyProtected = cbor("BF 10 7F 6C", "application/".encodeToByteArray().toHexString(), "64") +
                "test".encodeToByteArray() + cbor("FF FF")
        // {_ 1: -7}
        val signerProtected = cbor("BF 0126 FF")
        val sigStructure = cbor("8569") + "Signature".encodeToByteArray() +
                bodyProtected.bstr() + signerProtected.bstr() + byteArrayOf().bstr() + payload.bstr()
        val signature = es256(keyPair.private, sigStructure)
        // 98([_ (_ h'<body protected>'), {_ }, (_ h'<payload>'), [_ [_ (_ h'BF', h'0126FF'), {_ 4: …}, (_ h'<signature>')]]])
        val input = cbor("D862 9F") + bodyProtected.chunkedBstr(3) + cbor("BFFF") + payload.chunkedBstr(5, 6) +
                cbor("9F 9F") + signerProtected.chunkedBstr(1) + unprotectedKid + signature.chunkedBstr(40) + cbor("FF FF FF")
        // [h'<signer protected>', {_ 4: …}, h'<signature>']
        val reencodedSignature = cbor("83") + signerProtected.bstr() + unprotectedKid + signature.bstr()
        // [h'<body protected>', {_ }, h'<payload>', [<signature>]]: the parts, the arrays with definite lengths
        val reencoded = cbor("84") + bodyProtected.bstr() + cbor("BFFF") + payload.bstr() + cbor("81") + reencodedSignature
        val cose = CoseSign.Raw(input).typed<TestCoseHeader, TestCoseHeader, ByteArray>()
        val serializer = CoseSign.serializer(TestCoseHeader.serializer(), TestCoseHeader.serializer(), ByteArraySerializer())

        "decodes its body and signer headers" {
            listOf(cose.header, cose.signerHeaders) shouldBe listOf(
                TestCoseHeader(type = CoseContentType.MediaType("application/test")),
                listOf(TestCoseHeader(algorithm = CoseAlgorithm.Signature.ES256, keyId = "key-11".encodeToByteArray())),
            )
        }

        "decodes the joined content of its chunked payload" {
            cose.payload shouldBe payload
        }

        "authenticates the joined content of its chunked protected headers" {
            cose.signatureInput(0) shouldBe sigStructure
        }

        "verifies" {
            cose.verifies(keyPair.public) shouldBe true
        }

        "keeps its indefinite-length unprotected headers byte-exact" {
            listOf(cose.raw.unprotectedHeader.encoded, cose.raw.signatures[0].unprotectedHeader.encoded)
                .map { it.toHexString() } shouldBe listOf("bfff", unprotectedKid.toHexString())
        }

        "re-encodes its parts unchanged, with definite lengths and untagged" {
            cose.encodeToByteArray() shouldBe reencoded
        }

        "re-encodes its signature's parts unchanged, with a definite length" {
            cose.raw.signatures[0].encodeToByteArray() shouldBe reencodedSignature
        }

        "re-encodes with its tag when asked for" {
            cose.encodeToByteArray(tagged = true) shouldBe cbor("D862") + reencoded
        }

        "re-encodes to an equal message" {
            CoseSign.Raw(cose.encodeToByteArray()).typed<TestCoseHeader, TestCoseHeader, ByteArray>() shouldBe cose
        }

        "is written untagged by its serializer" {
            coseCompliantSerializer.encodeToByteArray(serializer, cose) shouldBe reencoded
        }

        "decodes through coseCompliantSerializer to the message parsed directly" {
            coseCompliantSerializer.decodeFromByteArray(serializer, input) shouldBe cose
        }

        "verifies again after re-encoding" {
            CoseSign.Raw(cose.encodeToByteArray()).typed<TestCoseHeader, TestCoseHeader, ByteArray>()
                .verifies(keyPair.public) shouldBe true
        }
    }
}
