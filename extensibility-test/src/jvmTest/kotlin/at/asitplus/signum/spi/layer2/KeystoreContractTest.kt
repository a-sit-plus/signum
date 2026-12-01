package at.asitplus.signum.spi.layer2

import at.asitplus.signum.ProviderOperationFailed
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.DISCOURAGED
import at.asitplus.signum.dsl.PREFERRED
import at.asitplus.signum.dsl.REQUIRED
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.hardware
import at.asitplus.signum.indispensable.SelfAttestation
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.signum.remote.RemoteProviders
import at.asitplus.signum.supreme.os.JKSProvider
import at.asitplus.signum.supreme.os.JKSSigner
import at.asitplus.signum.supreme.os.JKSSignerConfiguration
import at.asitplus.signum.supreme.os.JKSSigningKeyConfiguration
import at.asitplus.signum.supreme.os.JavaKeyStoreOperationsProvider
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.asContextElement
import kotlinx.coroutines.async
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.future.await
import kotlinx.coroutines.withContext
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

/*
 * Contract tests for the JKS key store adapter (work package 4).
 *
 * Two gated `JavaKeyStoreOperationsProvider`s are registered after Supreme's built-in, so the lookup order is
 * FRONT, BACK, built-in. Both decline unless the current test armed them (suites run concurrently in one JVM).
 * Key store contents are observed through the public `withBackingObject` / `file` configurations.
 */

/** Holds a hook until the test releases it; [reached] completes when the hook arrives. */
class KsGate {
    val reached = CompletableDeferred<Unit>()
    val release = CompletableFuture<Unit>()

    /** Suspends (cancellably) until released. */
    suspend fun pass() {
        reached.complete(Unit)
        release.await()
    }
}

/** One test's behaviour of [FrontJksOps] and [BackJksOps]. */
class KsScenario {
    /** FRONT generates a P-256 key pair whose certificate is signed with [frontCertAlgorithm]; otherwise it declines. */
    @Volatile var frontGenerates = false
    @Volatile var frontCertAlgorithm: SignatureAlgorithm = EcdsaAlgorithm.withSHA256
    /** Thrown by FRONT's `createKeyPair` (after its gate, if any). */
    @Volatile var frontFailure: (() -> Throwable)? = null
    /** Thrown by FRONT's `getJKSSigner` (after its gate, if any). FRONT otherwise declines signer construction. */
    @Volatile var frontSignerFailure: (() -> Throwable)? = null
    /** BACK generates a P-256 key pair; otherwise it declines. */
    @Volatile var backGenerates = false

    val frontCreateCalls = AtomicInteger()
    val backCreateCalls = AtomicInteger()
    val frontSignerCalls = AtomicInteger()
    /** Gates consumed in call order by FRONT's `createKeyPair` / `getJKSSigner`. */
    val createGates = ConcurrentLinkedQueue<KsGate>()
    val signerGates = ConcurrentLinkedQueue<KsGate>()
    /** Key pairs FRONT returned, in order. */
    val frontKeys = CopyOnWriteArrayList<KeyPair>()
}

private val ksArm = ThreadLocal<KsScenario?>()

/** Arms the gated JKS operations for [block] (thread-local, propagated into the coroutine). */
suspend fun <T> KsScenario.armed(block: suspend () -> T): T = withContext(ksArm.asContextElement(this)) { block() }

private fun p256() = KeyPairGenerator.getInstance("EC").run { initialize(ECGenParameterSpec("secp256r1")); generateKeyPair() }

private object FrontJksOps : JavaKeyStoreOperationsProvider {
    override suspend fun createKeyPair(config: JKSSigningKeyConfiguration): Pair<SignatureAlgorithm, KeyPair>? {
        val s = ksArm.get() ?: return null
        s.frontCreateCalls.incrementAndGet()
        s.createGates.poll()?.pass()
        s.frontFailure?.let { throw it() }
        if (!s.frontGenerates) return null
        return Pair(s.frontCertAlgorithm, p256().also { s.frontKeys += it })
    }

    override suspend fun getJKSSigner(jcaPrivateKey: PrivateKey, alias: String, config: JKSSignerConfiguration, attestation: SelfAttestation): JKSSigner? {
        val s = ksArm.get() ?: return null
        s.frontSignerCalls.incrementAndGet()
        s.signerGates.poll()?.pass()
        s.frontSignerFailure?.let { throw it() }
        return null
    }
}

private object BackJksOps : JavaKeyStoreOperationsProvider {
    override suspend fun createKeyPair(config: JKSSigningKeyConfiguration): Pair<SignatureAlgorithm, KeyPair>? {
        val s = ksArm.get() ?: return null
        s.backCreateCalls.incrementAndGet()
        return if (s.backGenerates) Pair(EcdsaAlgorithm.withSHA256, p256()) else null
    }

    override suspend fun getJKSSigner(jcaPrivateKey: PrivateKey, alias: String, config: JKSSignerConfiguration, attestation: SelfAttestation): JKSSigner? = null
}

private object KeystoreProviders {
    private val installed by lazy {
        RemoteProviders.install() // installs Supreme
        ServiceLoader.register<JavaKeyStoreOperationsProvider>(BackJksOps)
        ServiceLoader.register<JavaKeyStoreOperationsProvider>(FrontJksOps)
    }
    fun install() = installed
}

/** A certificate signature algorithm that no provider (Signum or JCA) can sign with. */
private object UnsignableCertAlgorithm : SignatureAlgorithm {
    override val sourceRepresentation = SourceRepresentationStorage()
    override fun toString() = "UnsignableCertAlgorithm"
}

/** A JKS provider over a fresh in-memory [KeyStore] that the test can inspect directly. */
private class ObservedJks {
    val store: KeyStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null) }
    val provider = JKSProvider { withBackingObject { store = this@ObservedJks.store } }
    fun has(alias: String) = store.containsAlias(alias)
    fun publicKeyOf(alias: String) = store.getCertificate(alias).publicKey.toPublicKey()
}

private fun tempStore(): Path = Files.createTempFile("ks-contract", ".p12").also { Files.delete(it) }
private fun fileJks(path: Path) = JKSProvider { file { file = path; password = "pw".toCharArray() } }

/** Waits until [gate] is reached, or returns `false` if [job] finished first (the hook was never reached). */
private suspend fun reachedBeforeCompletion(gate: KsGate, job: Job): Boolean =
    select {
        gate.reached.onAwait { true }
        job.onJoin { false }
    }

/**
 * A reaches key generation (holding the alias); B then runs to completion. B must fail with [NoSuchElementException]
 * without generating a key, A completes, and A's key is the stored one.
 */
private suspend fun concurrentCreateForOneAlias(alias: String, create: suspend () -> JKSSigner, storedKey: suspend () -> Any) {
    val gateA = KsGate()
    val gateB = KsGate()
    val s = KsScenario().apply { frontGenerates = true; createGates += gateA; createGates += gateB }
    supervisorScope {
        val a = async(Dispatchers.IO) { s.armed { create() } }
        gateA.reached.await()
        val b = async(Dispatchers.IO) { s.armed { create() } }
        val bReachedGeneration = reachedBeforeCompletion(gateB, b)
        gateB.release.complete(Unit)
        val outcomeB = b.awaitOutcome()
        gateA.release.complete(Unit)
        val outcomeA = a.awaitOutcome()
        bReachedGeneration shouldBe false
        outcomeB.exceptionOrNull().shouldBeInstanceOf<NoSuchElementException>()
        s.frontCreateCalls.get() shouldBe 1
        val winner = outcomeA.getOrThrow()
        storedKey() shouldBe winner.publicKey
        alias shouldBe winner.alias
    }
}

val KeystoreContractTest by matrixSuite {
    KeystoreProviders.install()

    "key generation (JavaKeyStoreOperationsProvider.createKeyPair)" - {
        "E5 a provider failing in createKeyPair surfaces ProviderOperationFailed; later backends are untouched and the alias stays absent" {
            val jks = ObservedJks()
            val s = KsScenario().apply { frontFailure = { IOException("remote key store unreachable") }; backGenerates = true }
            s.armed { shouldThrow<ProviderOperationFailed> { jks.provider.createSigningKey("e5") { ec { } } } }
            s.frontCreateCalls.get() shouldBe 1
            s.backCreateCalls.get() shouldBe 0
            jks.has("e5") shouldBe false
            jks.provider.createSigningKey("e5").alias shouldBe "e5" // the reservation was released
        }

        "E5 an explicit ProviderOperationFailed from createKeyPair escapes unchanged; later backends are untouched" {
            val jks = ObservedJks()
            val failure = ProviderOperationFailed("createKeyPair", "FrontJksOps")
            val s = KsScenario().apply { frontFailure = { failure }; backGenerates = true }
            s.armed { shouldThrow<ProviderOperationFailed> { jks.provider.createSigningKey("e5-pof") } } shouldBeSameInstanceAs failure
            s.backCreateCalls.get() shouldBe 0
            jks.has("e5-pof") shouldBe false
        }

        "E5 an early null decline lets the next provider generate the key" {
            val jks = ObservedJks()
            val s = KsScenario().apply { backGenerates = true }
            val signer = s.armed { jks.provider.createSigningKey("e5-null") }
            s.frontCreateCalls.get() shouldBe 1
            s.backCreateCalls.get() shouldBe 1
            jks.publicKeyOf("e5-null") shouldBe signer.publicKey
        }

        "E5 an early UnsupportedCryptoException declines; the next provider generates the key" {
            val jks = ObservedJks()
            val s = KsScenario().apply { frontFailure = { UnsupportedCryptoException("not mine") }; backGenerates = true }
            val signer = s.armed { jks.provider.createSigningKey("e5-uce") }
            s.backCreateCalls.get() shouldBe 1
            jks.publicKeyOf("e5-uce") shouldBe signer.publicKey
        }

        "KS1 caller cancellation during key generation leaves the alias absent and later backends untouched" {
            val jks = ObservedJks()
            val gate = KsGate()
            val s = KsScenario().apply { frontGenerates = true; backGenerates = true; createGates += gate }
            supervisorScope {
                val job = launch(Dispatchers.IO) { s.armed { val _ = jks.provider.createSigningKey("ks1") } }
                gate.reached.await()
                job.cancel()
                gate.release.complete(Unit)
                job.join()
            }
            s.backCreateCalls.get() shouldBe 0
            jks.has("ks1") shouldBe false
            jks.provider.createSigningKey("ks1").alias shouldBe "ks1" // the reservation was released
        }

        "KS2 a certificate that cannot be signed after key generation fails with ProviderOperationFailed and leaves the alias absent" {
            val jks = ObservedJks()
            val s = KsScenario().apply { frontGenerates = true; frontCertAlgorithm = UnsignableCertAlgorithm; backGenerates = true }
            s.armed { shouldThrow<ProviderOperationFailed> { jks.provider.createSigningKey("ks2") } }
            s.backCreateCalls.get() shouldBe 0
            jks.has("ks2") shouldBe false
        }
    }

    "signer resolution (JavaKeyStoreOperationsProvider.getJKSSigner)" - {
        "X4 a terminal signer failure after key generation escapes unchanged and leaves the alias absent" {
            val jks = ObservedJks()
            val failure = ProviderOperationFailed("getJKSSigner", "FrontJksOps")
            val s = KsScenario().apply { frontGenerates = true; frontSignerFailure = { failure } }
            s.armed { shouldThrow<ProviderOperationFailed> { jks.provider.createSigningKey("x4") } } shouldBeSameInstanceAs failure
            jks.has("x4") shouldBe false
        }

        "X4 an ordinary signer failure after key generation surfaces ProviderOperationFailed and leaves the alias absent" {
            val jks = ObservedJks()
            val s = KsScenario().apply { frontGenerates = true; frontSignerFailure = { IllegalStateException("signer backend down") } }
            s.armed { shouldThrow<ProviderOperationFailed> { jks.provider.createSigningKey("x4-ise") } }
            jks.has("x4-ise") shouldBe false
            jks.provider.createSigningKey("x4-ise").alias shouldBe "x4-ise" // the reservation was released
        }

        "X4 caller cancellation while the signer is resolved leaves the alias absent (no partial commit)" {
            val jks = ObservedJks()
            val gate = KsGate()
            val s = KsScenario().apply { frontGenerates = true; signerGates += gate }
            supervisorScope {
                val job = launch(Dispatchers.IO) { s.armed { val _ = jks.provider.createSigningKey("x4-cancel") } }
                gate.reached.await()
                job.cancel()
                gate.release.complete(Unit)
                job.join()
            }
            jks.has("x4-cancel") shouldBe false
            jks.provider.createSigningKey("x4-cancel").alias shouldBe "x4-cancel" // the reservation was released
        }

        "X4 an early null decline in getJKSSigner lets the built-in construct the signer" {
            val jks = ObservedJks()
            val s = KsScenario().apply { frontGenerates = true }
            val signer = s.armed { jks.provider.createSigningKey("x4-null") }
            signer.shouldBeInstanceOf<JKSSigner.EC>()
            s.frontSignerCalls.get() shouldBe 1
            jks.publicKeyOf("x4-null") shouldBe signer.publicKey
        }

        "KS3 getSignerForKey: a terminal signer failure escapes unchanged; the built-in does not construct a signer" {
            val jks = ObservedJks()
            val _ = jks.provider.createSigningKey("ks3")
            val failure = ProviderOperationFailed("getJKSSigner", "FrontJksOps")
            val s = KsScenario().apply { frontSignerFailure = { failure } }
            s.armed { shouldThrow<ProviderOperationFailed> { jks.provider.getSignerForKey("ks3") } } shouldBeSameInstanceAs failure
            jks.has("ks3") shouldBe true
        }
    }

    "alias ownership and locking" - {
        "KS4 concurrent creates for one alias (in-memory store): the reserving create wins, the other fails fast without generating" {
            val jks = ObservedJks()
            concurrentCreateForOneAlias("ks4", create = { jks.provider.createSigningKey("ks4") }, storedKey = { jks.publicKeyOf("ks4") })
        }

        "KS5 concurrent creates for one alias (file store): the reserving create wins, the other fails fast without generating" {
            val path = tempStore()
            try {
                val jks = fileJks(path)
                concurrentCreateForOneAlias("ks5", create = { jks.createSigningKey("ks5") },
                    storedKey = { fileJks(path).getSignerForKey("ks5").publicKey })
            } finally {
                Files.deleteIfExists(path)
            }
        }

        "KS6 a create for another alias completes while a key generation is suspended (file store)" {
            val path = tempStore()
            try {
                val jks = fileJks(path)
                val gate = KsGate()
                val s = KsScenario().apply { frontGenerates = true; createGates += gate }
                supervisorScope {
                    val slow = async(Dispatchers.IO) { s.armed { jks.createSigningKey("ks6-slow") } }
                    gate.reached.await()
                    val other = async(Dispatchers.IO) { jks.createSigningKey("ks6-other") }
                    val otherOutcome = other.awaitOutcome()
                    gate.release.complete(Unit)
                    val _ = slow.awaitOutcome()
                    otherOutcome.exceptionOrNull() shouldBe null
                }
            } finally {
                Files.deleteIfExists(path)
            }
        }

        "KS7 a create completes while getSignerForKey is suspended in signer resolution (file store)" {
            val path = tempStore()
            try {
                val jks = fileJks(path)
                val _ = jks.createSigningKey("ks7-existing")
                val gate = KsGate()
                val s = KsScenario().apply { signerGates += gate }
                supervisorScope {
                    val reader = async(Dispatchers.IO) { s.armed { jks.getSignerForKey("ks7-existing") } }
                    gate.reached.await()
                    val other = async(Dispatchers.IO) { jks.createSigningKey("ks7-other") }
                    val otherOutcome = other.awaitOutcome()
                    gate.release.complete(Unit)
                    val _ = reader.awaitOutcome()
                    otherOutcome.exceptionOrNull() shouldBe null
                }
            } finally {
                Files.deleteIfExists(path)
            }
        }
    }

    "hardware backing DSL (JKS stores software keys)" - {
        "KS8 REQUIRED hardware backing fails with ProviderOperationFailed before any operations provider is consulted" {
            val jks = ObservedJks()
            val s = KsScenario().apply { frontGenerates = true; backGenerates = true }
            s.armed {
                shouldThrow<ProviderOperationFailed> { jks.provider.createSigningKey("ks8") { hardware { backing = REQUIRED } } }
            }
            s.frontCreateCalls.get() shouldBe 0
            s.backCreateCalls.get() shouldBe 0
            jks.has("ks8") shouldBe false
        }

        "KS9 PREFERRED hardware backing falls back to a software key in the key store" {
            val jks = ObservedJks()
            val signer = jks.provider.createSigningKey("ks9") { hardware { backing = PREFERRED } }
            jks.publicKeyOf("ks9") shouldBe signer.publicKey
        }

        "KS9 DISCOURAGED hardware backing creates a software key in the key store" {
            val jks = ObservedJks()
            val signer = jks.provider.createSigningKey("ks9-discouraged") { hardware { backing = DISCOURAGED } }
            jks.publicKeyOf("ks9-discouraged") shouldBe signer.publicKey
        }
    }
}

/** Awaits without throwing, so that all gates can be released before assertions run. */
private suspend fun <T> kotlinx.coroutines.Deferred<T>.awaitOutcome(): Result<T> =
    try { Result.success(await()) } catch (x: kotlinx.coroutines.CancellationException) { throw x } catch (x: Throwable) { Result.failure(x) }
