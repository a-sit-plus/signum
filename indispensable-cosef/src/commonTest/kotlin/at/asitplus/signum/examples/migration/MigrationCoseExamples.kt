package at.asitplus.signum.examples.migration

import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseContentType
import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.cosef.CoseIdentifier
import at.asitplus.signum.indispensable.cosef.CoseKey
import at.asitplus.signum.indispensable.cosef.CoseKeyOperation
import at.asitplus.signum.indispensable.cosef.CoseKeyParams
import at.asitplus.signum.indispensable.cosef.CoseKeyType
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.CoseSigner
import at.asitplus.signum.indispensable.cosef.CriticalHeadersSerializer
import at.asitplus.signum.indispensable.cosef.CwtClaimKeys.IanaRegistered.ClaimKeys.RFC8392
import at.asitplus.signum.indispensable.cosef.CwtClaims
import at.asitplus.signum.indispensable.cosef.coseKey
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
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
        @CborLabel(16) override val type: CoseContentType? = null,
        @CborLabel(2) @Serializable(with = CriticalHeadersSerializer::class)
        override val crit: List<CoseIdentifier>? = null,
        @CborLabel(3) override val contentType: CoseContentType? = null,
    ) : CoseHeader

    private val header = ExampleHeader(
        type = CoseContentType.MediaType("application/example+cose"),
    /* (2)! */ crit = listOf(CoseIdentifier.Numeric(16)),
    /* (3)! */ contentType = CoseContentType.MediaType("application/cbor"),
    )
// --8<-- [end:migration-cose-header]

// --8<-- [start:migration-cwt-claims]
    @Serializable
/* (1)! */ data class AppCwtClaims(
    /* (2)! */ @CborLabel(RFC8392.ISS) override val issuer: String? = null,
        @CborLabel(RFC8392.SUB) override val subject: String? = null,
    ) : CwtClaims
// --8<-- [end:migration-cwt-claims]

private val helloPayload = "hello COSE".encodeToByteArray()

/** The encoded COSE_Sign1 of the signing example, with the given [signer]. */
private suspend fun signedHello(signer: Signer): ByteArray =
    CoseSigner(signer).sign1(
        header = ExampleHeader(algorithm = CoseAlgorithm.Signature.ES256),
        payload = helloPayload,
    ).encodeToByteArray()

private val mdlDocType = coseCompliantSerializer.encodeToByteArray(mapOf("docType" to "org.iso.18013.5.1.mDL"))

val MigrationCoseExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installSupreme()

    "A COSE_Sign1" - {
        "verifies after serialization" {
            val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }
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
            verifier.verify(received.signatureInput(), received.signature) shouldBe SignatureVerifier.Success
        }
        "decodes its payload" {
            CoseSign1<ExampleHeader, ByteArray>(signedHello(Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } })).payload shouldBe helloPayload
        }
    }

    "The example header" - {
        "lists the type as critical" {
            header.crit shouldBe listOf(CoseIdentifier.Numeric(16))
        }
        "decodes to an equal header" {
            coseCompliantSerializer.decodeFromByteArray<ExampleHeader>(coseCompliantSerializer.encodeToByteArray(header)) shouldBe header
        }
    }

    "CWT claims decode to the claims they were encoded from" {
        // --8<-- [start:migration-cwt]
    /* (1)! */ val claims = AppCwtClaims(issuer = "https://issuer.example", subject = "alice")
    /* (2)! */ val cbor = coseCompliantSerializer.encodeToByteArray(claims)
    /* (3)! */ val parsed: AppCwtClaims = coseCompliantSerializer.decodeFromByteArray(cbor)
        // --8<-- [end:migration-cwt]
        parsed shouldBe claims
    }

    "Tags and embedding" - {
        "prefix the encoded items with their tag" {
            val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }
            val payload = "hello COSE".encodeToByteArray()
            val bytes = CoseSigner(signer).sign1(
                header = ExampleHeader(algorithm = CoseAlgorithm.Signature.ES256),
                payload = payload,
            ).encodeToByteArray()
            val docType = coseCompliantSerializer.encodeToByteArray(mapOf("docType" to "org.iso.18013.5.1.mDL"))

            // --8<-- [start:migration-cose-tags]
        /* (1)! */ val tagged = CborRaw.deserialize(bytes).tagged(18u).encoded
        /* (2)! */ val embedded = CborRaw.deserialize(docType).embedded().encoded
            // --8<-- [end:migration-cose-tags]
            tagged shouldBe byteArrayOf(0xD2.toByte()) + bytes
            embedded shouldBe byteArrayOf(0xD8.toByte(), 24) + coseCompliantSerializer.encodeToByteArray(docType.copyOf())
        }
        "keep a tagged COSE_Sign1 decodable" {
            val tagged = CborRaw.deserialize(signedHello(Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } })).tagged(18u).encoded
            CoseSign1<ExampleHeader, ByteArray>(tagged).payload shouldBe helloPayload
        }
        "keep an embedded item unwrappable to the original" {
            val embedded = CborRaw.deserialize(mdlDocType).embedded().encoded
            CborRaw.deserialize(embedded).unwrapEmbedded().encoded shouldBe mdlDocType
        }
    }

    "A COSE_Key converts back to the public key it was made from" {
        val publicKey = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }.publicKey

        // --8<-- [start:migration-cose-key]
    /* (1)! */ val coseKey = publicKey.coseKey
    /* (2)! */ val restored = coseKey.toPublicKey()
        // --8<-- [end:migration-cose-key]
        restored shouldBe publicKey
    }

    "A COSE_Key exposes the identifiers of its algorithm and operations" {
        val rawKey = ByteArray(32) { it.toByte() }

        // --8<-- [start:migration-cose-key-ops]
        val macKey = CoseKey(
            type = CoseKeyType.SYMMETRIC,
            keyId = "mac-key-1".encodeToByteArray(),
            algorithm = CoseAlgorithm.MAC.HS256,
        /* (1)! */ operations = setOf(CoseKeyOperation.MAC_CREATE, CoseKeyOperation.MAC_VERIFY),
            keyParams = CoseKeyParams.SymmKeyParams(rawKey),
        )
    /* (2)! */ val algorithmId = macKey.algorithm?.identifier
    /* (3)! */ val operationIds = macKey.operations.orEmpty().map { it.identifier }
        // --8<-- [end:migration-cose-key-ops]
        algorithmId shouldBe CoseIdentifier.Numeric(5)
        operationIds shouldBe listOf(CoseIdentifier.Numeric(9), CoseIdentifier.Numeric(10))
    }
}
