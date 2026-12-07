package at.asitplus.signum.supreme.sign

import at.asitplus.signum.builtInCurves
import at.asitplus.signum.dsl.*
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import kotlin.random.Random

/**
 * The default ECDSA verifier (the platform verifier on JVM, Android and iOS) rejects signatures whose encoding does
 * not fit the key's curve, although `r` and `s` are valid: platform APIs only see the DER form of `r` and `s`.
 */
val EcdsaSignatureLengthTests by matrixSuite {
    data(builtInCurves, nameFn = { it.toString() }) - { curve ->
        val data = Random.nextBytes(64)
        val fixture = Shared {
            val signer = Signer.Ephemeral { ec { this.curve = curve; digest = Digest.SHA256 } }
            val sig = signer.sign(data).signature as EcdsaSignature
            val verifier = (signer.signatureAlgorithm as EcdsaAlgorithm)
                .verifierFor(signer.publicKey as EcdsaPublicKey)
            verifier to sig
        }

        "a P1363 signature of the curve's scalar length verifies" {
            val (verifier, sig) = fixture.get()
            val exact = EcdsaSignature.fromP1363Bytes(curve, EcdsaSignature.DefiniteLength(curve.scalarLength.bytes, sig.r, sig.s).p1363Bytes)
            verifier.verify(data, exact) shouldBe SignatureVerifier.Success
        }

        "a DER signature verifies" {
            val (verifier, sig) = fixture.get()
            verifier.verify(data, EcdsaSignature.IndefiniteLength(sig.r, sig.s)) shouldBe SignatureVerifier.Success
        }

        data(listOf(1u, 16u), nameFn = { "padded by $it bytes" }) - { padding ->
            "a zero-padded P1363 signature is rejected" {
                val (verifier, sig) = fixture.get()
                val padded = EcdsaSignature.DefiniteLength(curve.scalarLength.bytes + padding, sig.r, sig.s).p1363Bytes
                shouldThrow<InvalidSignature> {
                    verifier.verify(data, EcdsaSignature.fromP1363Bytes(padded))
                }
            }
        }
    }
}
