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
    fun keyConversions() = runTest {
        val publicKey = Signer.Ephemeral { ec { } }.getOrThrow().publicKey

        // --8<-- [start:legacy-cose-key]
        /* (1)! */ val coseKey = publicKey.toCoseKey().getOrThrow()
        /* (2)! */ val restored = coseKey.toCryptoPublicKey().getOrThrow()
        // --8<-- [end:legacy-cose-key]
        restored shouldBe publicKey
    }
}
