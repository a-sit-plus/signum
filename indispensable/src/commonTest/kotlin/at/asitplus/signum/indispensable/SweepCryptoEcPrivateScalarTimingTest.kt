// Target: module `indispensable`, source set `commonTest`
// Path:   indispensable/src/commonTest/kotlin/at/asitplus/signum/indispensable/SweepCryptoEcPrivateScalarTimingTest.kt
//
// Finding: deriving the public key of a built-in-curve EC private key (PrivateKeyFormats.kt:141, and again in the
// WithPublicKey init block at :175) runs `BigInteger.times(Point)` (ECMath.kt:144), a double-and-add that performs
// one point addition per set bit of the secret scalar. Run time therefore tracks the Hamming weight of `d`. The same
// path runs for PKCS#8/SEC1 decoding, HPKE DeriveKeyPair/DeserializePrivateKey and every EcdsaPrivateKey.WithPublicKey.
//
// This is a coarse timing check: two scalars of the same bit length, one with Hamming weight 1 and one with the
// Hamming weight of n - 1 (about 160 for P-256). With a regular ladder both take the same number of group operations.
// Expected to FAIL on the current code: `ratio shouldBeLessThan 1.25` fails with a ratio of roughly 1.6 to 2.
package at.asitplus.signum.indispensable

import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import io.kotest.matchers.doubles.shouldBeLessThan
import kotlin.time.Duration
import kotlin.time.TimeSource

private fun minDerivationTime(curve: ShortWeierstrassCurve, d: BigInteger, rounds: Int): Duration {
    var best = Duration.INFINITE
    repeat(rounds) {
        val mark = TimeSource.Monotonic.markNow()
        val key = EcdsaPrivateKey.WithPublicKey(d, curve)
        val elapsed = mark.elapsedNow()
        check(key.publicKey.curve === curve)
        if (elapsed < best) best = elapsed
    }
    return best
}

val SweepCryptoEcPrivateScalarTimingTest by matrixSuite {
    "Deriving an EC public key takes the same time for scalars of equal length but different Hamming weight" {
        val curve = ECCurve.SECP_256_R_1
        val lowWeight = BigInteger.ONE.shl(255)          // 256 bits, Hamming weight 1
        val highWeight = curve.order - BigInteger.ONE    // 256 bits, Hamming weight ~160
        // warm-up (JIT on the JVM)
        repeat(3) { minDerivationTime(curve, lowWeight, 2); minDerivationTime(curve, highWeight, 2) }
        val fast = minDerivationTime(curve, lowWeight, 9)
        val slow = minDerivationTime(curve, highWeight, 9)
        val ratio = slow / fast
        ratio shouldBeLessThan 1.25
    }
}
