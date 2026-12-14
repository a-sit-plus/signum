// Target: module `supreme`, source set `commonTest`
// Path:   supreme/src/commonTest/kotlin/at/asitplus/signum/supreme/sign/SweepCryptoRawEcdsaTruncationTest.kt
//
// Finding: digest-less ECDSA ("Explicit `null` to sign over raw input") silently ignores every input byte past the
// curve's scalar length, on every platform verifier (KotlinEcdsaVerifier, JCA NONEwithECDSA, iOS EcdsaPreHashed).
// A signature over input X therefore also verifies for X || anything.
//
// Expected to FAIL on the current code: the "rejects ... longer than the scalar length" tests, with
// "Expected exception ... but no exception was thrown" (verify returns SignatureVerifier.Success).
package at.asitplus.signum.supreme.sign

import at.asitplus.signum.dsl.*
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.ShortWeierstrassCurve
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe
import kotlin.random.Random

/** Curves whose native digest is exactly as long as the scalar, so the digest is a canonical raw ECDSA input. */
private class RawEcdsaCase(val curve: ShortWeierstrassCurve, val digest: WellKnownDigest)

private val rawEcdsaCases = listOf(
    RawEcdsaCase(ECCurve.SECP_256_R_1, Digest.SHA256),
    RawEcdsaCase(ECCurve.SECP_384_R_1, Digest.SHA384),
)

/**
 * Signs a random message with the hashed algorithm (platform-neutral: iOS cannot sign raw input) and returns the
 * digest-less verifier, the digest (the raw ECDSA input that signature covers) and the signature.
 */
private suspend fun rawFixture(case: RawEcdsaCase): Triple<SignatureVerifier, ByteArray, at.asitplus.signum.indispensable.Signature> {
    val message = Random.nextBytes(100)
    val signer = Signer.Ephemeral { ec { curve = case.curve; digest = case.digest } }
    val signature = signer.sign(message).signature
    val rawInput = case.digest.digest(message)
    val verifier = EcdsaAlgorithm(null, case.curve).verifierFor(signer.publicKey)
    return Triple(verifier, rawInput, signature)
}

val SweepCryptoRawEcdsaTruncationTest by matrixSuite {
    "Digest-less ECDSA verification" - {
        "accepts the exact raw input that was signed" - {
            rawEcdsaCases.asData(nameFn = { it.curve.name }) test { case ->
                val (verifier, rawInput, signature) = rawFixture(case)
                verifier.verify(rawInput, signature) shouldBe SignatureVerifier.Success
            }
        }
        // 16 extra bytes keep the input at <= 64 bytes, so the JCA NONEwithECDSA path does not reject it for length.
        "rejects raw input longer than the scalar length instead of ignoring the excess bytes" - {
            rawEcdsaCases.asData(nameFn = { it.curve.name }) test { case ->
                val (verifier, rawInput, signature) = rawFixture(case)
                shouldThrowAny { verifier.verify(rawInput + Random.nextBytes(16), signature) }
            }
        }
    }
}
