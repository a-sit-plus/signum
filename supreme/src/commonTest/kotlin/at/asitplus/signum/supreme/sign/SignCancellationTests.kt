package at.asitplus.signum.supreme.sign

import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.SignatureResult
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.UnlockFailed
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.random.Random
import kotlin.time.Duration.Companion.seconds

private val keyGenerators: Map<String, suspend () -> Signer> = mapOf(
    "EC" to { Signer.Ephemeral { ec {} } },
    "RSA" to { Signer.Ephemeral { rsa {} } }
)

private val dummySignature: EcdsaSignature = EcdsaSignature.IndefiniteLength(BigInteger.ONE, BigInteger.ONE)

val SignCancellationTests by matrixSuite {
    keyGenerators.forEach { (keyType, createSigner) ->
        keyType - {
            "sign succeeds normally" {
                val signer = createSigner()
                val data = Random.Default.nextBytes(64)
                signer.sign(data).shouldBeInstanceOf<SignatureResult.Success<*>>()
            }

            "sign respects coroutine cancellation" {
                val signer = createSigner()
                val data = Random.Default.nextBytes(64)
                shouldThrow<CancellationException> {
                    coroutineScope {
                        cancel()
                        signer.sign(data)
                    }
                }
            }

            "sign works within withTimeout" {
                val signer = createSigner()
                val data = Random.Default.nextBytes(64)
                val result = withTimeout(5.seconds) {
                    signer.sign(data)
                }
                result.shouldBeInstanceOf<SignatureResult.Success<*>>()
            }

            "sign propagates CancellationException instead of wrapping it" {
                val signer = createSigner()
                val data = Random.Default.nextBytes(64)
                val parentJob = Job()
                parentJob.cancel()
                shouldThrow<CancellationException> {
                    withContext(parentJob) {
                        signer.sign(data)
                    }
                }
            }
        }
    }

    "SignatureResult.make" - {
        "wraps a user-initiated cancellation as Failure" {
            val problem = UnlockFailed("user cancelled")
            val result = SignatureResult.make<EcdsaSignature> { throw problem }
            result.shouldBeInstanceOf<SignatureResult.Failure>().problem shouldBe problem
        }

        "rethrows other exceptions" {
            shouldThrow<IllegalStateException> {
                SignatureResult.make<EcdsaSignature> { throw IllegalStateException("boom") }
            }
        }

        "does not run the operation if already cancelled" {
            var ran = false
            shouldThrow<CancellationException> {
                coroutineScope {
                    cancel()
                    SignatureResult.make { ran = true; dummySignature }
                }
            }
            ran shouldBe false
        }

        "discards a signature produced after cancellation" {
            val job = Job()
            shouldThrow<CancellationException> {
                withContext(job) {
                    SignatureResult.make {
                        job.cancel()
                        dummySignature
                    }
                }
            }
        }

        "reports cancellation, not UnlockFailed, if a prompt was dismissed by cancellation" {
            val job = Job()
            shouldThrow<CancellationException> {
                withContext(job) {
                    SignatureResult.make<EcdsaSignature> {
                        job.cancel()
                        throw UnlockFailed("prompt dismissed")
                    }
                }
            }
        }

        "propagates cancellation thrown by the operation" {
            shouldThrow<CancellationException> {
                SignatureResult.make<EcdsaSignature> { throw CancellationException("cancelled inside") }
            }
            currentCoroutineContext()[Job]?.isActive shouldBe true
        }
    }
}
