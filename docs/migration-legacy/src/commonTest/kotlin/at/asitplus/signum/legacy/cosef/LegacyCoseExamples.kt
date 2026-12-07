package at.asitplus.signum.legacy.cosef

import at.asitplus.signum.indispensable.cosef.*
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.supreme.sign.Signer
import at.asitplus.signum.supreme.sign.verifierFor
import at.asitplus.signum.supreme.sign.verify
import at.asitplus.signum.supreme.signature
import io.kotest.matchers.shouldBe
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray
import kotlinx.serialization.ExperimentalSerializationApi
import kotlin.test.Test

class LegacyCoseExamples {
    @OptIn(ExperimentalSerializationApi::class)
    @Test
    fun createAndVerifySign1() = runTest {
        val signer = Signer.Ephemeral { ec { } }.getOrThrow()
        val publicKey = signer.publicKey
        val payload = "hello COSE".encodeToByteArray()
        val protectedHeader = CoseHeader(algorithm = CoseAlgorithm.Signature.ES256)

        // --8<-- [start:legacy-cose-sign1]
        /* (1)! */ val toBeSigned = CoseSigned.prepare(
            protectedHeader = protectedHeader,
            payload = payload,
            payloadSerializer = ByteArraySerializer(),
        )
        /* (2)! */ val signature = signer.sign(coseCompliantSerializer.encodeToByteArray(toBeSigned)).signature
        /* (3)! */ val signed = CoseSigned.create(
            protectedHeader = protectedHeader,
            payload = payload,
            signature = signature,
            payloadSerializer = ByteArraySerializer(),
        )
        /* (4)! */ val bytes = signed.serialize(ByteArraySerializer())
        // --8<-- [end:legacy-cose-sign1]

        // --8<-- [start:legacy-cose-verify]
        /* (1)! */ val received = CoseSigned.deserialize(ByteArraySerializer(), bytes).getOrThrow()
        val algorithm = received.protectedHeader.algorithm
        /* (2)! */ require(algorithm is CoseAlgorithm.Signature) { "Not a COSE signature algorithm" }
        /* (3)! */ val verifier = algorithm.algorithm.verifierFor(publicKey).getOrThrow()
        /* (4)! */ verifier.verify(received.prepareCoseSignatureInput(), received.signature).getOrThrow()
        // --8<-- [end:legacy-cose-verify]
        received.payload?.toList() shouldBe payload.toList()
    }

    @OptIn(ExperimentalSerializationApi::class)
    @Test
    fun tagsAndEmbeddedItems() = runTest {
        val signer = Signer.Ephemeral { ec { } }.getOrThrow()
        val payload = "hello COSE".encodeToByteArray()
        val protectedHeader = CoseHeader(algorithm = CoseAlgorithm.Signature.ES256)
        val toBeSigned = CoseSigned.prepare(protectedHeader, payload = payload, payloadSerializer = ByteArraySerializer())
        val signature = signer.sign(coseCompliantSerializer.encodeToByteArray(toBeSigned)).signature
        val bytes = CoseSigned.create(protectedHeader, payload = payload, signature = signature, payloadSerializer = ByteArraySerializer())
            .serialize(ByteArraySerializer())
        val docType = coseCompliantSerializer.encodeToByteArray(mapOf("docType" to "org.iso.18013.5.1.mDL"))

        // --8<-- [start:legacy-cose-tags]
        /* (1)! */ val tagged = byteArrayOf(0xD8.toByte(), 18) + bytes
        /* (2)! */ val embedded = byteArrayOf(0xD8.toByte(), 24) + coseCompliantSerializer.encodeToByteArray(docType)
        // --8<-- [end:legacy-cose-tags]
        tagged.size shouldBe bytes.size + 2
        embedded.size shouldBe docType.size + 4
    }

    @Test
    fun headerParameters() {
        // --8<-- [start:legacy-cose-header]
        val header = CoseHeader(
            type = "application/example+cose",
            /* (1)! */ criticalHeaders = "[16]",
            /* (2)! */ contentType = "application/cbor",
        )
        // --8<-- [end:legacy-cose-header]
        header.criticalHeaders shouldBe "[16]"
    }

    @Test
    fun cwtClaims() {
        // --8<-- [start:legacy-cwt]
        /* (1)! */ val claims = CborWebToken(issuer = "https://issuer.example", subject = "alice")
        /* (2)! */ val cbor = coseCompliantSerializer.encodeToByteArray(claims)
        /* (3)! */ val parsed: CborWebToken = coseCompliantSerializer.decodeFromByteArray(cbor)
        // --8<-- [end:legacy-cwt]
        parsed shouldBe claims
    }

    @Test
    fun keyConversions() = runTest {
        val publicKey = Signer.Ephemeral { ec { } }.getOrThrow().publicKey

        // --8<-- [start:legacy-cose-key]
        /* (1)! */ val coseKey = publicKey.toCoseKey().getOrThrow()
        /* (2)! */ val restored = coseKey.toCryptoPublicKey().getOrThrow()
        // --8<-- [end:legacy-cose-key]
        restored shouldBe publicKey
    }

    @Test
    fun keyOperationsAndIdentifiers() {
        val rawKey = ByteArray(32) { it.toByte() }

        // --8<-- [start:legacy-cose-key-ops]
        val macKey = CoseKey(
            type = CoseKeyType.SYMMETRIC,
            keyId = "mac-key-1".encodeToByteArray(),
            algorithm = CoseAlgorithm.MAC.HS256,
            /* (1)! */ operations = arrayOf(CoseKeyOperation.MAC_CREATE, CoseKeyOperation.MAC_VERIFY),
            keyParams = CoseKeyParams.SymmKeyParams(rawKey),
        )
        /* (2)! */ val algorithmId = macKey.algorithm?.coseValue
        /* (3)! */ val operationIds = macKey.operations.orEmpty().map { it.value }
        // --8<-- [end:legacy-cose-key-ops]
        algorithmId shouldBe 5
        operationIds shouldBe listOf(9, 10)
    }
}
