package at.asitplus.signum.remote

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.dsl.VerifierConfiguration
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.getJCASignatureInstance
import at.asitplus.signum.indispensable.parseJCASignature
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.SignatureInput
import at.asitplus.signum.indispensable.sign.SignatureResult
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.SignatureVerifierProvider
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.signerFor
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.indispensable.toJcaPrivateKey
import at.asitplus.signum.supreme.sign.SupremeJVMVerifierProvider
import at.asitplus.testballoon.matrix.matrixSuite
import io.ktor.client.plugins.ClientRequestException
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.ints.shouldBeGreaterThanOrEqual
import io.kotest.matchers.ints.shouldBeLessThanOrEqual
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldNotBeInstanceOf
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration.Companion.milliseconds

/*
 * Phase 1 of SPI_FALLTHROUGH_PLAN.md: did `verifierFor` (item 3) and `createSignerForKey` (item 2) need `suspend`?
 * Ground rule: a provider that needs `runBlocking` is an API gap. A lazy handle only counts as an alternative if
 * callers cannot tell the difference.
 *
 * Shapes:
 *  S1  the current `suspend` SPI (the remote providers in RemoteProviders.kt, reached through the real lookup)
 *  S2  the old non-suspend signature, bridged with runBlocking
 *  S3  the old non-suspend signature, returning a lazy handle that does its I/O on first use
 */

// ---------------------------------------------------------------- old (non-suspend) shapes

/** The pre-change, non-suspend shape of `SignatureVerifierProvider.verifierFor`. */
private fun interface LegacyVerifierFactory {
    fun verifierFor(algorithm: EcdsaAlgorithm, key: EcdsaPublicKey): SignatureVerifier?
}
/** The pre-change, non-suspend shape of `InMemoryKeysProvider.createSignerForKey`. */
private fun interface LegacySignerFactory {
    fun createSignerForKey(algorithm: EcdsaAlgorithm, key: EcdsaPrivateKey.WithPublicKey): Signer?
}

private fun s2Verifier(hsm: RemoteHsm) = LegacyVerifierFactory { alg, key ->
    runBlocking {
        if (!hsm.call("supports", "curve" to key.curve.jcaName!!).bool("supported")) null
        else RemoteEcdsaVerifier(hsm, alg, key)
    }
}
private fun s3Verifier(hsm: RemoteHsm) = LegacyVerifierFactory { alg, key -> RemoteEcdsaVerifier(hsm, alg, key) }

private fun s2Signer(hsm: RemoteHsm) = LegacySignerFactory { alg, key ->
    runBlocking {
        val handle = hsm.call("import", "curve" to key.publicKey.curve.jcaName!!,
            "pkcs8" to key.toJcaPrivateKey().encoded, "spki" to key.publicKey.spki()).str("handle")
        RemoteEcdsaSigner(hsm, handle, key.publicKey, alg)
    }
}

/** S3 for signers: imports on the first `sign`. */
private class LazyImportSigner(
    val hsm: RemoteHsm, private val key: EcdsaPrivateKey.WithPublicKey, override val signatureAlgorithm: EcdsaAlgorithm,
) : Signer {
    override val publicKey: EcdsaPublicKey get() = key.publicKey
    override val mayRequireUserUnlock get() = false
    private var handle: String? = null
    override suspend fun sign(data: SignatureInput): SignatureResult<*> = SignatureResult.make<Signature> {
        val h = handle ?: hsm.call("import", "curve" to key.publicKey.curve.jcaName!!,
            "pkcs8" to key.toJcaPrivateKey().encoded, "spki" to key.publicKey.spki()).str("handle").also { handle = it }
        val alg = signatureAlgorithm.getJCASignatureInstance().algorithm
        signatureAlgorithm.parseJCASignature(
            hsm.call("sign", "handle" to h, "alg" to alg, "data" to data.data.collect()).bytes("sig"))
    }
}
private fun s3Signer(hsm: RemoteHsm) = LegacySignerFactory { alg, key -> LazyImportSigner(hsm, key, alg) }

/** S3 under the current suspend SPI: claims every ECDSA lookup without asking the server. */
private class LazyVerifierProvider(val hsm: RemoteHsm) : SignatureVerifierProvider {
    override suspend fun verifierFor(algorithm: at.asitplus.signum.indispensable.sign.SignatureAlgorithm,
                                     key: at.asitplus.signum.indispensable.PublicKey, config: VerifierConfiguration) =
        if (algorithm is EcdsaAlgorithm && key is EcdsaPublicKey) RemoteEcdsaVerifier(hsm, algorithm, key) else null
}

// ---------------------------------------------------------------- measurement helpers

/**
 * Runs [block] on the single-threaded [dispatcher]. While its remote request is held at [gate], checks whether another
 * coroutine on the same dispatcher can still run; then releases the gate. Returns the block's result and that answer.
 */
private suspend fun <T> responsiveWhileHeld(
    dispatcher: CoroutineDispatcher, gate: RemoteHsm.Fault.Gate, block: suspend () -> T,
): Pair<T, Boolean> = coroutineScope {
    val call = async(dispatcher) { block() }
    gate.reached.await()
    val probe = async(dispatcher) { }
    val responsive = withTimeoutOrNull(500.milliseconds) { probe.await() } != null
    gate.gate.complete(Unit)
    probe.await()
    call.await() to responsive
}

/** Runs [block] on [dispatcher] while a ticker on the same dispatcher counts; returns the ticks seen during [block]. */
private suspend fun <T> ticksDuring(dispatcher: CoroutineDispatcher, block: suspend () -> T): Pair<T, Int> = coroutineScope {
    val ticks = AtomicInteger()
    val ticker = launch(dispatcher) { while (isActive) { delay(5); ticks.incrementAndGet() } }
    delay(30)
    val start = ticks.get()
    val result = withContext(dispatcher) { block() }
    val seen = ticks.get() - start
    ticker.cancelAndJoin()
    result to seen
}

private suspend fun <T> singleThread(block: suspend (CoroutineDispatcher) -> T): T {
    val executor = Executors.newSingleThreadExecutor()
    return try { block(executor.asCoroutineDispatcher()) } finally { executor.shutdownNow() }
}

private suspend fun localKey(curve: ECCurve = ECCurve.SECP_256_R_1): EcdsaPrivateKey.WithPublicKey {
    @OptIn(SecretExposure::class)
    return Signer.Ephemeral { ec { this.curve = curve } }.exportPrivateKey() as EcdsaPrivateKey.WithPublicKey
}

private const val LATENCY_MS = 300L

val SuspendChallengeTest by matrixSuite {
    RemoteProviders.install()

    "item 3 (verifierFor)" - {
        "blocking: S1 leaves a single-threaded dispatcher responsive while the request is held, S2 blocks it" {
            val key = localKey().publicKey
            val alg = EcdsaAlgorithm.withSHA256
            singleThread { d ->
                RemoteHsm().use { hsm ->
                    val gate1 = RemoteHsm.Fault.Gate().also { hsm.inject("supports", it) }
                    val (v1, s1Responsive) = responsiveWhileHeld(d, gate1) { hsm.armed { alg.verifierFor(key) } }
                    v1.shouldBeInstanceOf<RemoteEcdsaVerifier>()
                    s1Responsive shouldBe true
                    val gate2 = RemoteHsm.Fault.Gate().also { hsm.inject("supports", it) }
                    val (v2, s2Responsive) = responsiveWhileHeld(d, gate2) { s2Verifier(hsm).verifierFor(alg, key) }
                    v2.shouldBeInstanceOf<RemoteEcdsaVerifier>()
                    s2Responsive shouldBe false
                }
            }
        }

        "cancellation: S1 abandons the request, S2 runs it to completion" {
            val key = localKey().publicKey
            val alg = EcdsaAlgorithm.withSHA256
            RemoteHsm().use { hsm ->
                val gate1 = RemoteHsm.Fault.Gate().also { hsm.inject("supports", it) }
                coroutineScope {
                    val job = launch(Dispatchers.Default) { val _ = hsm.armed { alg.verifierFor(key) } }
                    gate1.reached.await()
                    job.cancelAndJoin()
                }
                hsm.log.last().awaitOutcome(RemoteHsm.Outcome.ABANDONED) shouldBe RemoteHsm.Outcome.ABANDONED

                val gate2 = RemoteHsm.Fault.Gate().also { hsm.inject("supports", it) }
                coroutineScope {
                    val job = launch(Dispatchers.IO) { val _ = s2Verifier(hsm).verifierFor(alg, key) }
                    gate2.reached.await()
                    job.cancel()
                    delay(100)
                    try {
                        hsm.log.last().outcome shouldBe RemoteHsm.Outcome.IN_FLIGHT
                        job.isCompleted shouldBe false
                    } finally {
                        gate2.gate.complete(Unit)
                    }
                    job.join()
                }
                hsm.log.last().outcome shouldBe RemoteHsm.Outcome.COMPLETED
            }
        }

        "claim/decline: S1 declines an unsupported key at lookup, so another provider serves; S3 claims it and fails at verify" {
            val priv = localKey()
            val alg = EcdsaAlgorithm.withSHA256
            val data = byteArrayOf(1, 2, 3)
            val sig = alg.signerFor(priv).sign(data).signature
            RemoteHsm(supportedCurves = setOf("secp384r1")).use { hsm ->
                // S1 through the real lookup: the remote provider asks, declines, the built-in verifies
                val v1 = hsm.armed { alg.verifierFor(priv.publicKey) }
                v1.shouldNotBeInstanceOf<RemoteEcdsaVerifier>()
                v1.verify(data, sig)

                // S3 in the same position: claims the lookup; the failure only surfaces at verify, after the
                // provider choice is final, and the built-in behind it is never asked
                lateinit var config: VerifierConfiguration
                val _ = alg.verifierFor(priv.publicKey) { config = this }
                val providers = ServiceLoader.ServiceProviders<SignatureVerifierProvider>(
                    "SignatureVerifierProvider", listOf(LazyVerifierProvider(hsm), SupremeJVMVerifierProvider))
                val v3 = providers.get(alg) { verifierFor(it, priv.publicKey, config) }
                v3.shouldBeInstanceOf<RemoteEcdsaVerifier>()
                shouldThrow<ClientRequestException> { v3.verify(data, sig) }
            }
        }

        "round trips: S1 needs one more request than S3 (the capability check)" {
            val priv = localKey()
            val alg = EcdsaAlgorithm.withSHA256
            val data = byteArrayOf(4, 5, 6)
            val sig = alg.signerFor(priv).sign(data).signature
            RemoteHsm().use { hsm ->
                hsm.armed { alg.verifierFor(priv.publicKey) }.verify(data, sig)
                val s1 = hsm.log.size
                s3Verifier(hsm).verifierFor(alg, priv.publicKey)!!.verify(data, sig)
                val s3 = hsm.log.size - s1
                println("item3 round trips: S1=$s1, S3=$s3")
                s1 shouldBe 2
                s3 shouldBe 1
            }
        }
    }

    "item 2 (createSignerForKey)" - {
        "blocking: S1 leaves a single-threaded dispatcher responsive while the import is held, S2 blocks it" {
            val priv = localKey()
            val alg = EcdsaAlgorithm.withSHA256
            singleThread { d ->
                RemoteHsm().use { hsm ->
                    val gate1 = RemoteHsm.Fault.Gate().also { hsm.inject("import", it) }
                    val (s1, s1Responsive) = responsiveWhileHeld(d, gate1) { hsm.armed { alg.signerFor(priv) } }
                    s1.shouldBeInstanceOf<RemoteEcdsaSigner>()
                    s1Responsive shouldBe true
                    val gate2 = RemoteHsm.Fault.Gate().also { hsm.inject("import", it) }
                    val (s2, s2Responsive) = responsiveWhileHeld(d, gate2) { s2Signer(hsm).createSignerForKey(alg, priv) }
                    s2.shouldBeInstanceOf<RemoteEcdsaSigner>()
                    s2Responsive shouldBe false
                }
            }
        }

        "cancellation: S1 abandons the import, S2 completes it (the key lands in the HSM anyway)" {
            val priv = localKey()
            val alg = EcdsaAlgorithm.withSHA256
            RemoteHsm().use { hsm ->
                val gate1 = RemoteHsm.Fault.Gate().also { hsm.inject("import", it) }
                coroutineScope {
                    val job = launch(Dispatchers.Default) { val _ = hsm.armed { alg.signerFor(priv) } }
                    gate1.reached.await()
                    job.cancelAndJoin()
                }
                hsm.log.last().awaitOutcome(RemoteHsm.Outcome.ABANDONED) shouldBe RemoteHsm.Outcome.ABANDONED
                hsm.keysImported.get() shouldBe 0

                val gate2 = RemoteHsm.Fault.Gate().also { hsm.inject("import", it) }
                coroutineScope {
                    val job = launch(Dispatchers.IO) { val _ = s2Signer(hsm).createSignerForKey(alg, priv) }
                    gate2.reached.await()
                    job.cancel()
                    delay(100)
                    try {
                        job.isCompleted shouldBe false
                    } finally {
                        gate2.gate.complete(Unit)
                    }
                    job.join()
                }
                hsm.keysImported.get() shouldBe 1 // imported although the caller had cancelled
            }
        }

        "fail-fast: S1 fails the import at signerFor with ClientRequestException; S3 defers it to the first sign" {
            val priv = localKey()
            val alg = EcdsaAlgorithm.withSHA256
            RemoteHsm(supportedCurves = setOf("secp384r1")).use { hsm ->
                // S1 through the real lookup: the rejected import is terminal, no other provider receives the key
                shouldThrow<ClientRequestException> { hsm.armed { alg.signerFor(priv) } }
                hsm.ops() shouldBe listOf("import")

                val s3 = s3Signer(hsm).createSignerForKey(alg, priv)!!
                hsm.ops() shouldBe listOf("import") // nothing happened yet: the caller holds a signer for a key the HSM rejects
                shouldThrow<ClientRequestException> { s3.sign(byteArrayOf(1)) }
                hsm.ops() shouldBe listOf("import", "import")
            }
        }

        "round trips: S1 and S3 both import once and sign on each call" {
            val priv = localKey()
            val alg = EcdsaAlgorithm.withSHA256
            val data = byteArrayOf(7, 8, 9)
            val verifier = alg.verifierFor(priv.publicKey)
            RemoteHsm().use { hsm ->
                val s1 = hsm.armed { alg.signerFor(priv) }
                hsm.ops() shouldBe listOf("import")
                repeat(2) { verifier.verify(data, s1.sign(data).signature) }
                val s1Ops = hsm.ops()
                val s3 = s3Signer(hsm).createSignerForKey(alg, priv)!!
                hsm.ops() shouldBe s1Ops
                repeat(2) { verifier.verify(data, s3.sign(data).signature) }
                s1Ops shouldBe listOf("import", "sign", "sign")
                hsm.ops().drop(s1Ops.size) shouldBe s1Ops
                println("item2 round trips: S1=2, S3=2 for first sign; one additional request for second sign")
            }
        }
    }
}

