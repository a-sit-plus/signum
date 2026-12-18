package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.sign.SignatureInput
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.CborLabel

@Serializable
private data class BodyAlgorithmHeader(@CborLabel(1) override val algorithm: CoseAlgorithm) : CoseHeader

/** Counts the signatures it creates, so that a test can tell whether signing started at all. */
private class CountingSigner(private val inner: Signer) : Signer by inner {
    var signatures = 0
    override suspend fun sign(data: SignatureInput) = inner.sign(data).also { signatures++ }
}

val CoseSignAlgorithmPlacementTest by matrixSuite {
    Signum.installSupreme()

    "A COSE_Sign signature without an algorithm of its own" - {
        "is refused before any signer runs if the body's algorithm is unprotected" {
            val signer = CountingSigner(Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } })
            val body = CoseHeaderWrapped(
                BodyAlgorithmHeader(CoseAlgorithm.Signature.ES256),
                BodyAlgorithmHeader.serializer(),
                unprotectedLabels = setOf(CoseIdentifier.Numeric(1)),
            )
            val failure = shouldThrow<IllegalArgumentException> {
                CoseSigner(signer).sign(body, "payload".encodeToByteArray(), listOf(CoseHeaderWrapped(EmptyCoseHeader)))
            }
            failure.message shouldContain "protected bucket"
            signer.signatures shouldBe 0
        }
        "signs with the body's algorithm if it is protected" {
            val signer = CountingSigner(Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } })
            val body = CoseHeaderWrapped(BodyAlgorithmHeader(CoseAlgorithm.Signature.ES256), BodyAlgorithmHeader.serializer())
            val signed = CoseSigner(signer).sign(body, "payload".encodeToByteArray(), listOf(CoseHeaderWrapped(EmptyCoseHeader)))
            signed.signatures.size shouldBe 1
            signer.signatures shouldBe 1
        }
    }
}
