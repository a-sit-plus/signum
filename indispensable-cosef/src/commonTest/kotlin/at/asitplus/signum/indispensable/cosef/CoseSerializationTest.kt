package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.testballoon.matrix.*
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer

/** The structures of 3.x: `CoseSigned` was a `COSE_Sign1`, `CoseMac` a `COSE_Mac0`. */
private enum class Structure { SIGN1, MAC0 }

/**
 * A message as Signum 3.x wrote it (`CoseSigned`, `CoseMac`), with the structure 3.x authenticated for it
 * (`CoseInput`). [create] makes the same message through the current API; it is `null` where it cannot:
 * creating a `COSE_Mac0` needs a MAC provider, which the common tests do not have, and Signum writes a protected
 * header in its own parameter order.
 */
private class Message3x(
    val name: String,
    val structure: Structure,
    val wire: String,
    val header: TestCoseHeader,
    val payloadSerializer: KSerializer<*>,
    val payload: Any?,
    /** The content of the payload byte string, `null` if the payload is detached. */
    val plainPayload: String?,
    val toBeAuthenticated: String,
    val externalAad: ByteArray = byteArrayOf(),
    val detachedPayload: ByteArray? = null,
    val create: (suspend () -> ByteArray)? = null,
)

/** What the current API decodes from a [Message3x]. */
private class Decoded(
    val header: TestCoseHeader,
    val payload: Any?,
    val plainPayload: ByteArray?,
    val encoded: ByteArray,
    val toBeAuthenticated: ByteArray,
)

private fun Message3x.decode(): Decoded {
    val bytes = wire.hexBytes()
    // the outer tag is not kept: it is up to the application, so it is written only when asked for
    val tagged = CborRaw.deserialize(bytes).tags.isNotEmpty()
    @Suppress("UNCHECKED_CAST")
    val serializer = payloadSerializer as KSerializer<Any?>
    return when (structure) {
        Structure.SIGN1 -> CoseSign1.Raw(bytes).typed(serializer, TestCoseHeader.serializer()).let {
            Decoded(it.header, it.payload, it.raw.plainPayload, it.encodeToByteArray(tagged), it.signatureInput(externalAad, detachedPayload))
        }

        Structure.MAC0 -> CoseMac0.Raw(bytes).typed(serializer, TestCoseHeader.serializer()).let {
            Decoded(it.header, it.payload, it.raw.plainPayload, it.encodeToByteArray(tagged), it.macInput(externalAad, detachedPayload))
        }
    }
}

private val DATA_CLASS_PAYLOAD = DataClass("This is the content.")

/** [DATA_CLASS_PAYLOAD] as an embedded CBOR data item: tag 24 around the byte string of `{"content": "…"}`. */
private const val DATA_CLASS_PAYLOAD_HEX = "D818581EA167636F6E74656E7474$CONTENT_HEX"

/** The protected header `{16: "t", 1: …}`: not in the order Signum writes it. */
private const val REORDERED_RS256_HEX = "A210617401390100"
private const val REORDERED_HS256_HEX = "A21061740105"

private val messages3x = listOf(
    Message3x(
        "COSE_Sign1 with a byte array payload", Structure.SIGN1,
        wire = "8445${RS256_HEADER_HEX}A054${CONTENT_HEX}43626172",
        header = RS256_HEADER, payloadSerializer = ByteArraySerializer(), payload = CONTENT, plainPayload = CONTENT_HEX,
        toBeAuthenticated = "846A5369676E61747572653145${RS256_HEADER_HEX}4054$CONTENT_HEX",
        create = { fakeRs256CoseSigner().sign1(RS256_HEADER, CONTENT).encodeToByteArray() },
    ),
    Message3x(
        "COSE_Sign1 with a data class payload", Structure.SIGN1,
        wire = "8445${RS256_HEADER_HEX}A05822${DATA_CLASS_PAYLOAD_HEX}43626172",
        header = RS256_HEADER, payloadSerializer = DataClass.serializer(), payload = DATA_CLASS_PAYLOAD,
        plainPayload = DATA_CLASS_PAYLOAD_HEX,
        toBeAuthenticated = "846A5369676E61747572653145${RS256_HEADER_HEX}405822$DATA_CLASS_PAYLOAD_HEX",
        create = { fakeRs256CoseSigner().sign1(RS256_HEADER, DATA_CLASS_PAYLOAD).encodeToByteArray() },
    ),
    Message3x(
        "COSE_Sign1 with a detached payload", Structure.SIGN1,
        wire = "8445${RS256_HEADER_HEX}A0F643626172",
        header = RS256_HEADER, payloadSerializer = ByteArraySerializer(), payload = null, plainPayload = null,
        toBeAuthenticated = "846A5369676E61747572653145${RS256_HEADER_HEX}4054$CONTENT_HEX",
        detachedPayload = CONTENT,
        create = { fakeRs256CoseSigner().sign1(RS256_HEADER, CONTENT, detached = true).encodeToByteArray() },
    ),
    Message3x(
        "COSE_Sign1 with an unprotected key ID and external AAD", Structure.SIGN1,
        wire = "8445${RS256_HEADER_HEX}A104410154${CONTENT_HEX}43626172",
        header = RS256_HEADER.copy(keyId = byteArrayOf(1)), payloadSerializer = ByteArraySerializer(), payload = CONTENT,
        plainPayload = CONTENT_HEX,
        toBeAuthenticated = "846A5369676E61747572653145${RS256_HEADER_HEX}4C11AA22BB33CC44DD5500669954$CONTENT_HEX",
        externalAad = EXTERNAL_AAD,
        create = {
            fakeRs256CoseSigner().sign1(
                RS256_HEADER.copy(keyId = byteArrayOf(1)), CONTENT,
                unprotectedLabels = setOf(CoseIdentifier.Numeric(4)), externalAad = EXTERNAL_AAD,
            ).encodeToByteArray()
        },
    ),
    Message3x(
        "COSE_Sign1 with an empty protected header", Structure.SIGN1,
        // the algorithm in the unprotected header
        wire = "8440${RS256_HEADER_HEX}54${CONTENT_HEX}43626172",
        header = RS256_HEADER, payloadSerializer = ByteArraySerializer(), payload = CONTENT, plainPayload = CONTENT_HEX,
        toBeAuthenticated = "846A5369676E617475726531404054$CONTENT_HEX",
        create = {
            fakeRs256CoseSigner().sign1(RS256_HEADER, CONTENT, unprotectedLabels = setOf(CoseIdentifier.Numeric(1)))
                .encodeToByteArray()
        },
    ),
    Message3x(
        "COSE_Sign1 with a protected header in foreign order", Structure.SIGN1,
        wire = "8448${REORDERED_RS256_HEX}A054${CONTENT_HEX}43626172",
        header = RS256_HEADER.copy(type = CoseContentType.MediaType("t")), payloadSerializer = ByteArraySerializer(), payload = CONTENT,
        plainPayload = CONTENT_HEX,
        toBeAuthenticated = "846A5369676E61747572653148${REORDERED_RS256_HEX}4054$CONTENT_HEX",
    ),
    // RFC 9052 Appendix C.2.1
    Message3x(
        "COSE_Sign1 of RFC 9052 Appendix C.2.1, tagged", Structure.SIGN1,
        wire = "D28443${ES256_HEADER_HEX}A10442313154${CONTENT_HEX}58408EB33E4CA31D1C465AB05AAC34CC6B23D58FEF5C083106C4D25A" +
                "91AEF0B0117E2AF9A291AA32E14AB834DC56ED2A223444547E01F11D3B0916E5A4C345CACB36",
        header = ES256_HEADER.copy(keyId = "11".encodeToByteArray()), payloadSerializer = ByteArraySerializer(),
        payload = CONTENT, plainPayload = CONTENT_HEX,
        toBeAuthenticated = "846A5369676E61747572653143${ES256_HEADER_HEX}4054$CONTENT_HEX",
    ),
    Message3x(
        "COSE_Mac0 with a byte array payload", Structure.MAC0,
        wire = "8443${HS256_HEADER_HEX}A054${CONTENT_HEX}40",
        header = HS256_HEADER, payloadSerializer = ByteArraySerializer(), payload = CONTENT, plainPayload = CONTENT_HEX,
        toBeAuthenticated = "84644D41433043${HS256_HEADER_HEX}4054$CONTENT_HEX",
    ),
    Message3x(
        "COSE_Mac0 with a data class payload", Structure.MAC0,
        wire = "8443${HS256_HEADER_HEX}A05822${DATA_CLASS_PAYLOAD_HEX}43626172",
        header = HS256_HEADER, payloadSerializer = DataClass.serializer(), payload = DATA_CLASS_PAYLOAD,
        plainPayload = DATA_CLASS_PAYLOAD_HEX,
        toBeAuthenticated = "84644D41433043${HS256_HEADER_HEX}405822$DATA_CLASS_PAYLOAD_HEX",
    ),
    Message3x(
        "COSE_Mac0 with a detached payload", Structure.MAC0,
        wire = "8443${HS256_HEADER_HEX}A0F640",
        header = HS256_HEADER, payloadSerializer = ByteArraySerializer(), payload = null, plainPayload = null,
        toBeAuthenticated = "84644D41433043${HS256_HEADER_HEX}4054$CONTENT_HEX",
        detachedPayload = CONTENT,
    ),
    Message3x(
        "COSE_Mac0 with an unprotected key ID and external AAD", Structure.MAC0,
        wire = "8443${HS256_HEADER_HEX}A104410154${CONTENT_HEX}43626172",
        header = HS256_HEADER.copy(keyId = byteArrayOf(1)), payloadSerializer = ByteArraySerializer(), payload = CONTENT,
        plainPayload = CONTENT_HEX,
        toBeAuthenticated = "84644D41433043${HS256_HEADER_HEX}4C11AA22BB33CC44DD5500669954$CONTENT_HEX",
        externalAad = EXTERNAL_AAD,
    ),
    Message3x(
        "COSE_Mac0 with a protected header in foreign order", Structure.MAC0,
        wire = "8446${REORDERED_HS256_HEX}A054${CONTENT_HEX}40",
        header = HS256_HEADER.copy(type = CoseContentType.MediaType("t")), payloadSerializer = ByteArraySerializer(), payload = CONTENT,
        plainPayload = CONTENT_HEX,
        toBeAuthenticated = "84644D41433046${REORDERED_HS256_HEX}4054$CONTENT_HEX",
    ),
)

/**
 * Messages written by Signum 3.x stay readable, keep their bytes and authenticate the same structures; messages created
 * by the current API are byte for byte the ones 3.x created.
 */
val CoseSerializationTest by matrixSuite {

    data("messages written by 3.x", messages3x, nameFn = { it.name }) - { message ->
        "decode the header" {
            message.decode().header shouldBe message.header
        }

        "decode the payload" {
            when (val payload = message.decode().payload) {
                is ByteArray -> payload.hex() shouldBe (message.payload as ByteArray).hex()
                else -> payload shouldBe message.payload
            }
        }

        "keep the payload bytes as received" {
            message.decode().plainPayload?.hex() shouldBe message.plainPayload
        }

        "are written back unchanged, the outer tag when asked for" {
            message.decode().encoded.hex() shouldBe message.wire
        }

        "authenticate the structure 3.x authenticated" {
            message.decode().toBeAuthenticated.hex() shouldBe message.toBeAuthenticated
        }

        message.create?.let { create ->
            "are created byte for byte by the current API" {
                create().hex() shouldBe message.wire
            }
        }
    }

    "a byte array payload is no data class" - {
        "for a COSE_Sign1" {
            shouldThrow<SerializationException> {
                CoseSign1.Raw("8445${RS256_HEADER_HEX}A054${CONTENT_HEX}43626172".hexBytes())
                    .typed(DataClass.serializer(), TestCoseHeader.serializer())
            }
        }

        "for a COSE_Mac0" {
            shouldThrow<SerializationException> {
                CoseMac0.Raw("8443${HS256_HEADER_HEX}A054${CONTENT_HEX}40".hexBytes())
                    .typed(DataClass.serializer(), TestCoseHeader.serializer())
            }
        }
    }

    "a ByteStringWrapper payload is rejected" - {
        "when signing" {
            shouldThrow<IllegalArgumentException> {
                fakeRs256CoseSigner().sign1(RS256_HEADER, ByteStringWrapper("StringType"))
            }
        }

        // Creating a MAC needs a MAC provider, but the payload is rejected before the MAC is computed.
        "when creating a MAC" {
            shouldThrow<IllegalArgumentException> {
                CoseMacCreator(CoseAlgorithm.MAC.HS256, ByteArray(32)).mac0(HS256_HEADER, ByteStringWrapper("StringType"))
            }
        }
    }
}
