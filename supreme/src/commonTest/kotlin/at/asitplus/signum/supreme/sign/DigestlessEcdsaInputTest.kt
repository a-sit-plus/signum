package at.asitplus.signum.supreme.sign

import at.asitplus.signum.dsl.*
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PrimeFieldWeierstrassCurve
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
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import kotlin.random.Random

/** Each curve with its native digest, whose length is the most raw input digest-less ECDSA takes. */
private class RawEcdsaCase(val curve: PrimeFieldWeierstrassCurve, val digest: WellKnownDigest)

private val rawEcdsaCases = listOf(
    RawEcdsaCase(ECCurve.SECP_256_R_1, Digest.SHA256),
    RawEcdsaCase(ECCurve.SECP_384_R_1, Digest.SHA384),
    RawEcdsaCase(ECCurve.SECP_521_R_1, Digest.SHA512),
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

val DigestlessEcdsaInputTest by matrixSuite {
    "Digest-less ECDSA verification" - {
        "accepts the exact raw input that was signed" - {
            rawEcdsaCases.asData(nameFn = { it.curve.name }) test { case ->
                val (verifier, rawInput, signature) = rawFixture(case)
                verifier.verify(rawInput, signature) shouldBe SignatureVerifier.Success
            }
        }
        "rejects raw input longer than the native digest instead of ignoring the excess bytes" - {
            rawEcdsaCases.asData(nameFn = { it.curve.name }) test { case ->
                val (verifier, rawInput, signature) = rawFixture(case)
                shouldThrow<IllegalArgumentException> { verifier.verify(rawInput + Random.nextBytes(1), signature) }
            }
        }
    }
    "Digest-less ECDSA signing" - {
        rawEcdsaCases.asData(nameFn = { it.curve.name }) - { case ->
            suspend fun rawSigner() = Signer.Ephemeral { ec { curve = case.curve; digest = null } }
            "signs raw input as long as the native digest" {
                val signer = rawSigner()
                val input = Random.nextBytes(case.digest.outputLength.bytes.toInt())
                val signature = signer.sign(input).signature
                EcdsaAlgorithm(null, case.curve).verifierFor(signer.publicKey).verify(input, signature) shouldBe SignatureVerifier.Success
            }
            "rejects raw input longer than the native digest" {
                val signer = rawSigner()
                val input = Random.nextBytes(case.digest.outputLength.bytes.toInt() + 1)
                shouldThrow<IllegalArgumentException> { signer.sign(input) }
            }
        }
    }
}
