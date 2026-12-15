package at.asitplus.signum.supreme.sign

import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.nativeDigest
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

/** [signature] with s changed, so that it no longer verifies. */
private fun EcdsaSignature.withChangedS() = EcdsaSignature.fromRS(r, s xor BigInteger.ONE)

val RawEcdsaCrossCheckTest by matrixSuite {
    "Bouncy Castle raw signatures" - {
        rawEcdsaFixtures.asData(nameFn = { it.curve.name }) - { key ->
            key.signatures.asData(nameFn = { it.name }) - { fixture ->
                "the reference verifier accepts them" {
                    referenceEcdsaVerify(key.publicKey, fixture.input, fixture.signature) shouldBe true
                }
                "the reference verifier rejects them with a changed s" {
                    referenceEcdsaVerify(key.publicKey, fixture.input, fixture.signature.withChangedS()) shouldBe false
                }
                "the reference verifier rejects them over the hashed input" {
                    val hashed = key.curve.nativeDigest.digest(fixture.input)
                    referenceEcdsaVerify(key.publicKey, hashed, fixture.signature) shouldBe false
                }
                "Supreme's digest-less verifier accepts them" {
                    EcdsaAlgorithm(null, key.curve).verifierFor(key.publicKey)
                        .verify(fixture.input, fixture.signature) shouldBe SignatureVerifier.Success
                }
                "Supreme's digest-less verifier rejects them with a changed s" {
                    shouldThrow<InvalidSignature> {
                        EcdsaAlgorithm(null, key.curve).verifierFor(key.publicKey)
                            .verify(fixture.input, fixture.signature.withChangedS())
                    }
                }
            }
        }
    }

    "Ephemeral signers sign raw input, not its hash" - {
        rawEcdsaFixtures.asData(nameFn = { it.curve.name }) - { key ->
            rawEcdsaSigningTests(key.curve) { check ->
                check(Signer.Ephemeral { ec { curve = key.curve; digest = null } })
            }
        }
    }
}
