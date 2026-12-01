package at.asitplus.signum.legacy.cosef

import at.asitplus.signum.indispensable.cosef.*
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.supreme.sign.Signer
import at.asitplus.signum.supreme.signature
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray
import kotlinx.serialization.ExperimentalSerializationApi
import kotlin.test.Test
import kotlin.test.assertEquals

class LegacyCoseExamples {
    @OptIn(ExperimentalSerializationApi::class)
    @Test
    fun createAndVerifySign1() = runTest {
        val signer = Signer.Ephemeral().getOrThrow()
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
        // --8<-- [end:legacy-cose-sign1]
        val encoded = signed.serialize(ByteArraySerializer())

        // --8<-- [start:legacy-cose-verify]
        /* (1)! */ val received = CoseSigned.deserialize(ByteArraySerializer(), encoded).getOrThrow()
        /* (2)! */ val signatureInput = received.prepareCoseSignatureInput()
        // --8<-- [end:legacy-cose-verify]
        assertEquals(payload.toList(), received.payload?.toList())
        assertEquals(signature.rawByteArray.toList(), received.signature.rawByteArray.toList())
        assertEquals(signatureInput.isNotEmpty(), true)
    }

    @Test
    fun headerAndKeyConversions() = runTest {
        val signer = Signer.Ephemeral().getOrThrow()
        val publicKey = signer.publicKey

        // --8<-- [start:legacy-cose-header]
        /* (1)! */ val header = CoseHeader(
            criticalHeaders = "[16]",
            contentType = "application/example+cose",
        )
        // --8<-- [end:legacy-cose-header]

        // --8<-- [start:legacy-cose-key]
        /* (1)! */ val coseKey = publicKey.toCoseKey().getOrThrow()
        /* (2)! */ val restored = coseKey.toCryptoPublicKey().getOrThrow()
        // --8<-- [end:legacy-cose-key]
        assertEquals("[16]", header.criticalHeaders)
        assertEquals(publicKey, restored)
    }
}
