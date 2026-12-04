package at.asitplus.signum.supreme.sign

import at.asitplus.signum.dsl.*
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import kotlin.random.Random

/**
 * The default RSA verifier (the platform verifier on JVM, Android and iOS) rejects signatures that are not exactly as
 * long as the modulus with [InvalidSignature] (RFC 8017 Section 8.2.2, step 1).
 */
val RsaSignatureLengthTests by matrixSuite {
    data(RsaAlgorithm.Padding.entries, nameFn = { it.toString() }) - { padding ->
        val data = Random.nextBytes(64)
        // RSA key generation is expensive: the tests share one key and signature.
        val fixture = Shared {
            val signer = Signer.Ephemeral { rsa { this.padding = padding; digest = Digest.SHA256 } }
            val sig = signer.sign(data).signature as RsaSignature
            val verifier = (signer.signatureAlgorithm as RsaAlgorithm)
                .verifierFor(signer.publicKey as RsaPublicKey)
            verifier to sig
        }

        "a signature of the modulus length verifies" {
            val (verifier, sig) = fixture.get()
            verifier.verify(data, sig) shouldBe SignatureVerifier.Success
        }

        "a zero-prefixed signature is rejected" {
            val (verifier, sig) = fixture.get()
            shouldThrow<InvalidSignature> { verifier.verify(data, RsaSignature(byteArrayOf(0) + sig.rawBytes)) }
        }

        "a truncated signature is rejected" {
            val (verifier, sig) = fixture.get()
            shouldThrow<InvalidSignature> {
                verifier.verify(data, RsaSignature(sig.rawBytes.copyOfRange(1, sig.rawBytes.size)))
            }
        }
    }
}
