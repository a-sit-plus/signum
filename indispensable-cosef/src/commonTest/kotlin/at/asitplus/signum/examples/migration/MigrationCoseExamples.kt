package at.asitplus.signum.examples.migration

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseContentType
import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.cosef.CoseHeaderLabel
import at.asitplus.signum.indispensable.cosef.CoseSigned
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.cosef.toCoseKey
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupreme
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.encodeToByteArray

/*
 * Current counterparts of the legacy COSE examples (`docs/migration-legacy/.../cosef/LegacyCoseExamples.kt`),
 * used by `migration.md`. Same data, same structure.
 */
val MigrationCoseExamples by testSuite {
    Signum.installSupreme()

    test("create and verify COSE_Sign1") {
        val signer = Signer.Ephemeral { ec { } }
        val publicKey = signer.publicKey
        val payload = "hello COSE".encodeToByteArray()
        val protectedHeader = CoseHeader(algorithm = CoseAlgorithm.Signature.ES256)

        // --8<-- [start:migration-cose-sign1]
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
        // --8<-- [end:migration-cose-sign1]

        // --8<-- [start:migration-cose-verify]
        /* (1)! */ val received = CoseSigned.deserialize(ByteArraySerializer(), bytes)
        val algorithm = received.protectedHeader.algorithm
        /* (2)! */ require(algorithm is CoseAlgorithm.Signature) { "Not a COSE signature algorithm" }
        /* (3)! */ val verifier = algorithm.algorithm.verifierFor(publicKey)
        /* (4)! */ verifier.verify(received.prepareCoseSignatureInput(), received.signature)
        // --8<-- [end:migration-cose-verify]
        received.payload shouldBe payload
        verifier.verify(received.prepareCoseSignatureInput(), received.signature) shouldBe SignatureVerifier.Success
    }

    test("header parameters") {
        // --8<-- [start:migration-cose-header]
        val header = CoseHeader(
            type = "application/example+cose",
            /* (1)! */ criticalHeaders = listOf(CoseHeaderLabel.Numeric(16)),
            /* (2)! */ contentType = CoseContentType.MediaType("application/cbor"),
        )
        // --8<-- [end:migration-cose-header]
        header.criticalHeaders shouldBe listOf(CoseHeaderLabel.Numeric(16))
    }

    test("COSE_Key conversions") {
        val publicKey = Signer.Ephemeral { ec { } }.publicKey

        // --8<-- [start:migration-cose-key]
        /* (1)! */ val coseKey = publicKey.toCoseKey()
        /* (2)! */ val restored = coseKey.toPublicKey()
        // --8<-- [end:migration-cose-key]
        restored shouldBe publicKey
    }
}
