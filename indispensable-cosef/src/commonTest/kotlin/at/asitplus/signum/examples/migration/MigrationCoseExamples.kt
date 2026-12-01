package at.asitplus.signum.examples.migration

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseContentType
import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.cosef.CoseHeaderLabel
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.CoseSigner
import at.asitplus.signum.indispensable.cosef.CriticalHeadersSerializer
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.cosef.toCoseKey
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.signum.supreme.installSupreme
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.CborLabel
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray

/*
 * Current counterparts of the legacy COSE examples (`docs/migration-legacy/.../cosef/LegacyCoseExamples.kt`),
 * used by `migration.md`. Same data, same structure.
 */

// --8<-- [start:migration-cose-header]
@Serializable
/* (1)! */ data class ExampleHeader(
    @CborLabel(1) override val algorithm: CoseAlgorithm? = null,
    @CborLabel(16) override val type: String? = null,
    @CborLabel(2) @Serializable(with = CriticalHeadersSerializer::class)
    override val criticalHeaders: List<CoseHeaderLabel>? = null,
    @CborLabel(3) override val contentType: CoseContentType? = null,
) : CoseHeader

private val header = ExampleHeader(
    type = "application/example+cose",
    /* (2)! */ criticalHeaders = listOf(CoseHeaderLabel.Numeric(16)),
    /* (3)! */ contentType = CoseContentType.MediaType("application/cbor"),
)
// --8<-- [end:migration-cose-header]

val MigrationCoseExamples by testSuite {
    Signum.installSupreme()

    test("create and verify COSE_Sign1") {
        val signer = Signer.Ephemeral { ec { } }
        val publicKey = signer.publicKey
        val payload = "hello COSE".encodeToByteArray()
        val protectedHeader = ExampleHeader(algorithm = CoseAlgorithm.Signature.ES256)

        // --8<-- [start:migration-cose-sign1]
        /* (1)! */ val coseSigner = CoseSigner(signer)
        /* (2)! */ val signed = coseSigner.sign1(
            header = protectedHeader,
            payload = payload,
        )
        /* (3)! */ val bytes = signed.encodeToByteArray()
        // --8<-- [end:migration-cose-sign1]

        // --8<-- [start:migration-cose-verify]
        /* (1)! */ val received = CoseSign1<ExampleHeader, ByteArray>(bytes)
        val algorithm = received.header.algorithm
        /* (2)! */ require(algorithm is CoseAlgorithm.Signature) { "Not a COSE signature algorithm" }
        /* (3)! */ val verifier = algorithm.algorithm.verifierFor(publicKey)
        /* (4)! */ verifier.verify(received.signatureInput(), received.signature)
        // --8<-- [end:migration-cose-verify]
        received.payload shouldBe payload
        verifier.verify(received.signatureInput(), received.signature) shouldBe SignatureVerifier.Success
    }

    test("header parameters") {
        header.criticalHeaders shouldBe listOf(CoseHeaderLabel.Numeric(16))
        coseCompliantSerializer.decodeFromByteArray<ExampleHeader>(coseCompliantSerializer.encodeToByteArray(header)) shouldBe header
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
