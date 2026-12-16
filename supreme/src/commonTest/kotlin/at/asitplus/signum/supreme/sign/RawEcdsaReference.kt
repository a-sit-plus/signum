@file:OptIn(ExperimentalStdlibApi::class)

package at.asitplus.signum.supreme.sign

import at.asitplus.signum.ecmath.plus
import at.asitplus.signum.ecmath.times
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PrimeFieldWeierstrassCurve
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.nativeDigest
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.testballoon.matrix.MatrixSuiteScope
import com.ionspin.kotlin.bignum.integer.BigInteger
import com.ionspin.kotlin.bignum.integer.Sign
import io.kotest.assertions.withClue
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf

/*
 * Raw ECDSA (digest-less ECDSA, NONEwithECDSA) signs its input as the digest. A platform that hashed it anyway would
 * still verify its own signatures, so raw signing is only checked against an independent ground truth:
 *
 * - Bouncy Castle signs raw input at build time (`generateRawEcdsaFixtures`, data in `rawEcdsaFixtures`).
 * - The reference verifier below implements ECDSA verification on Signum's pure-Kotlin EC arithmetic, which no
 *   platform signer uses. Every target first checks it against the Bouncy Castle fixtures, then uses it to check the
 *   platform's own raw signatures in-process, so no data has to leave a device.
 */

/** A Bouncy Castle key and its raw ECDSA signatures (generated into `RawEcdsaFixtureData.kt`). */
internal class RawEcdsaKeyFixture(
    val curve: PrimeFieldWeierstrassCurve,
    publicKey: String,
    val signatures: List<RawEcdsaSignatureFixture>,
) {
    val publicKey = EcdsaPublicKey.fromAnsiX963Bytes(curve, publicKey.hexToByteArray())
}

/** A raw input and Bouncy Castle's raw ECDSA signature of it. */
internal class RawEcdsaSignatureFixture(val name: String, input: String, r: String, s: String) {
    val input = input.hexToByteArray()
    val signature = EcdsaSignature.fromRS(BigInteger.parseString(r, 16), BigInteger.parseString(s, 16))
    override fun toString() = name
}

internal fun rawEcdsaFixtureFor(curve: ECCurve) = rawEcdsaFixtures.single { it.curve === curve }

/**
 * Textbook ECDSA verification (SEC 1 Section 4.1.4) of [signature] over the raw [input], without hashing it: [input]
 * is the digest, of which only the leftmost bits up to the bit length of the group order count.
 */
internal fun referenceEcdsaVerify(publicKey: EcdsaPublicKey, input: ByteArray, signature: EcdsaSignature): Boolean {
    val curve = publicKey.publicPoint.curve
    val n = curve.order
    val r = signature.r
    val s = signature.s
    if (r < BigInteger.ONE || r >= n || s < BigInteger.ONE || s >= n) return false
    val excessBits = input.size * 8 - n.bitLength()
    val e = BigInteger.fromByteArray(input, Sign.POSITIVE).let { if (excessBits > 0) it shr excessBits else it }
    val w = s.modInverse(n)
    val u1 = (e * w).mod(n)
    val u2 = (r * w).mod(n)
    val point = (u1 * curve.generator) + (u2 * publicKey.publicPoint)
    if (point.isPointAtInfinity) return false
    return point.normalize().x.residue.mod(n) == r
}

/**
 * Asserts that this digest-less ECDSA signer signs [input] raw: the reference verifier accepts the signature over
 * [input], and rejects it over [input] hashed with the curve's native digest, which a signer that hashes would have
 * signed.
 */
internal suspend fun Signer.shouldSignRaw(input: ByteArray) {
    signatureAlgorithm.shouldBeInstanceOf<EcdsaAlgorithm>().digest shouldBe null
    val key = publicKey.shouldBeInstanceOf<EcdsaPublicKey>()
    val signature = sign(input).signature.shouldBeInstanceOf<EcdsaSignature>()
    withClue("reference verification over the raw input") {
        referenceEcdsaVerify(key, input, signature) shouldBe true
    }
    withClue("reference verification over the hashed input") {
        referenceEcdsaVerify(key, key.curve.nativeDigest.digest(input), signature) shouldBe false
    }
}

/**
 * One test per Bouncy Castle fixture input of [curve], each checking [Signer.shouldSignRaw] with a digest-less signer
 * on [curve]. [withSigner] creates that signer, runs the check with it, and disposes of it.
 */
internal fun MatrixSuiteScope.rawEcdsaSigningTests(
    curve: ECCurve,
    withSigner: suspend (check: suspend (Signer) -> Unit) -> Unit,
) {
    rawEcdsaFixtureFor(curve).signatures.asData(nameFn = { it.name }) test { fixture ->
        withSigner { signer -> signer.shouldSignRaw(fixture.input) }
    }
}
