package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.internals.test.withRandomIndefiniteLengths
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.property.Arb
import io.kotest.property.arbitrary.arbitrary
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.random.Random

// Received COSE messages round-trip to equal messages: whatever a sender chose outside the authenticated bytes
// (indefinite lengths, chunked byte strings, the outer tag) may change on re-encoding, but the protected headers,
// the payload and the signatures or tags do not, so the re-encoded message still verifies.

/** Joins hex segments (spaces inside a segment are ignored) into the bytes they spell. */
private fun cbor(vararg segments: String): ByteArray = segments.joinToString("").replace(" ", "").hexToByteArray()

/** A definite-length byte string in preferred encoding, for contents shorter than 65536 bytes. */
private fun ByteArray.bstr(): ByteArray = when {
    size < 24 -> byteArrayOf((0x40 + size).toByte())
    size < 256 -> byteArrayOf(0x58, size.toByte())
    else -> byteArrayOf(0x59, (size shr 8).toByte(), size.toByte())
} + this

private fun es256(privateKey: PrivateKey, toBeSigned: ByteArray): ByteArray =
    Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initSign(privateKey)
        update(toBeSigned)
        sign()
    }

private fun verifiesEs256(publicKey: PublicKey, toBeSigned: ByteArray, signature: ByteArray): Boolean =
    Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initVerify(publicKey)
        update(toBeSigned)
        verify(signature)
    }

private fun hmacSha256(key: ByteArray, input: ByteArray): ByteArray =
    Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(input)

/** A received message: [bytes] with random indefinite lengths, tagged with its COSE tag if [tagged]. */
private class Received(val bytes: ByteArray, val tagged: Boolean) {
    override fun toString(): String = bytes.toHexString().let { if (it.length > 40) it.take(40) + "…" else it }
}

/**
 * A COSE message type: [build] signs or MACs a definite-length message from random parts, [parse] reads received
 * bytes, [typed] decodes the typed view, [reencode] writes a parsed message again, and [verifies] checks a typed
 * view's signature or tag.
 */
private class MessageKind(
    val name: String,
    val tagHex: String,
    val build: (Random) -> ByteArray,
    val parse: (ByteArray) -> CoseRaw,
    val typed: (CoseRaw) -> CoseTyped<*, *, *>,
    val verifies: (CoseTyped<*, *, *>) -> Boolean,
) {
    fun received(): Arb<Received> = arbitrary { source ->
        val tagged = source.random.nextBoolean()
        val definite = (if (tagged) cbor(tagHex) else byteArrayOf()) + build(source.random)
        Received(definite.withRandomIndefiniteLengths(source.random, chunklessStrings = false), tagged)
    }
}

val CoseRoundTripPropertyTest by matrixSuite {
    val keyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        .generateKeyPair()
    val macKey = Random.nextBytes(32)

    // {1: -7} (ES256) and {1: 5} (HS256)
    val protectedEs256 = cbor("A10126")
    val protectedHs256 = cbor("A10105")

    /** {4: h'<key ID>', -65537: h'<unknown>'}: a key ID and a parameter the header model does not declare. */
    fun unprotected(random: Random): ByteArray =
        cbor("A2 04") + random.nextBytes(random.nextInt(0, 9)).bstr() + cbor("3A00010000") +
                random.nextBytes(random.nextInt(0, 9)).bstr()

    fun payload(random: Random): ByteArray = random.nextBytes(random.nextInt(0, 300))

    val kinds = listOf(
        MessageKind(
            "COSE_Sign1", "D2",
            build = { random ->
                val payload = payload(random)
                val sigStructure = cbor("846A") + "Signature1".encodeToByteArray() +
                        protectedEs256.bstr() + byteArrayOf().bstr() + payload.bstr()
                cbor("84") + protectedEs256.bstr() + unprotected(random) + payload.bstr() +
                        es256(keyPair.private, sigStructure).bstr()
            },
            parse = { CoseSign1.Raw(it) },
            typed = { (it as CoseSign1.Raw).typed<TestCoseHeader, ByteArray>() },
            verifies = { cose ->
                cose as CoseSign1<*, *>
                verifiesEs256(keyPair.public, cose.signatureInput(), cose.raw.plainSignature)
            },
        ),
        MessageKind(
            "COSE_Mac0", "D1",
            build = { random ->
                val payload = payload(random)
                val macStructure = cbor("8464") + "MAC0".encodeToByteArray() +
                        protectedHs256.bstr() + byteArrayOf().bstr() + payload.bstr()
                cbor("84") + protectedHs256.bstr() + unprotected(random) + payload.bstr() +
                        hmacSha256(macKey, macStructure).bstr()
            },
            parse = { CoseMac0.Raw(it) },
            typed = { (it as CoseMac0.Raw).typed<TestCoseHeader, ByteArray>() },
            verifies = { cose ->
                cose as CoseMac0<*, *>
                hmacSha256(macKey, cose.macInput()).contentEquals(cose.raw.plainTag)
            },
        ),
        MessageKind(
            "COSE_Sign", "D862",
            build = { random ->
                val payload = payload(random)
                // an empty body protected header: the zero-length byte string
                val sigStructure = cbor("8569") + "Signature".encodeToByteArray() +
                        byteArrayOf().bstr() + protectedEs256.bstr() + byteArrayOf().bstr() + payload.bstr()
                val signature = cbor("83") + protectedEs256.bstr() + unprotected(random) +
                        es256(keyPair.private, sigStructure).bstr()
                cbor("84 40") + unprotected(random) + payload.bstr() + cbor("81") + signature
            },
            parse = { CoseSign.Raw(it) },
            typed = { (it as CoseSign.Raw).typed<TestCoseHeader, TestCoseHeader, ByteArray>() },
            verifies = { cose ->
                cose as CoseSign<*, *, *>
                verifiesEs256(keyPair.public, cose.signatureInput(0), cose.raw.signatures[0].plainSignature)
            },
        ),
    )

    // 64 cases each: every case signs once, so the suite runs in a few seconds.
    data("message types", kinds, nameFn = { it.name }) - { kind ->
        property("a received message re-encodes to an equal message", kind.received(), iterations = 64,
            nameFn = { index, received -> "$index: $received" }) test { received ->
            val raw = kind.parse(received.bytes)
            kind.parse(raw.encodeToByteArray()) shouldBe raw
        }

        property("a received message re-encoded with its tag decodes to an equal message", kind.received(),
            iterations = 64, nameFn = { index, received -> "$index: $received" }) test { received ->
            val raw = kind.parse(received.bytes)
            kind.parse(raw.encodeToByteArray(tagged = true)) shouldBe raw
        }

        property("a received message keeps its typed view after re-encoding", kind.received(), iterations = 64,
            nameFn = { index, received -> "$index: $received" }) test { received ->
            val raw = kind.parse(received.bytes)
            kind.typed(kind.parse(raw.encodeToByteArray(tagged = received.tagged))) shouldBe kind.typed(raw)
        }

        property("a received message verifies after re-encoding", kind.received(), iterations = 64,
            nameFn = { index, received -> "$index: $received" }) test { received ->
            val raw = kind.parse(received.bytes)
            kind.verifies(kind.typed(kind.parse(raw.encodeToByteArray()))) shouldBe true
        }
    }
}
