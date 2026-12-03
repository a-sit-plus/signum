package at.asitplus.signum.contract.cancellation

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.EphemeralSignerConfiguration
import at.asitplus.signum.dsl.InMemorySignerConfiguration
import at.asitplus.signum.dsl.VerifierConfiguration
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.DigestOperationProvider
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCode
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCodeOperationProvider
import at.asitplus.signum.indispensable.mac.mac
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.InMemoryKeysProvider
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.SignatureVerifierProvider
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.signum.remote.RemoteEcdsaSigner
import at.asitplus.signum.remote.RemoteEcdsaVerifier
import at.asitplus.signum.remote.RemoteHsm
import at.asitplus.signum.remote.RemoteHsm.Fault
import at.asitplus.signum.remote.RemoteHsm.Outcome
import at.asitplus.signum.remote.awaitOutcome
import at.asitplus.signum.remote.bytes
import at.asitplus.signum.remote.registerAsProviders
import at.asitplus.signum.remote.str
import at.asitplus.signum.supreme.installSupreme
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.assertions.withClue
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldContainExactlyInAnyOrder
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.ints.shouldBeGreaterThan
import io.kotest.matchers.longs.shouldBeLessThan
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import io.ktor.client.plugins.ResponseException
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import java.io.IOException
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

// ------------------------------------------------------------------------------------------------ operations

/**
 * An operation looked up through the registry, and the HSM request whose fault the test steers.
 * The `*_UPLOAD` variants target a request sent after the input iterator was obtained.
 */
internal enum class Operation(val label: String, val faultedRequest: String) {
    DIGEST("digest", "digest-init"),
    DIGEST_UPLOAD("digest (while uploading input)", "digest-update"),
    MAC("MAC", "hmac-init"),
    MAC_UPLOAD("MAC (while uploading input)", "hmac-update"),
    EPHEMERAL_SIGNER("ephemeral signer", "generate"),
    VERIFIER("verifier", "supports");

    /** Whether the faulted request is sent after the input iterator was obtained. */
    val afterInputIterator get() = faultedRequest.endsWith("-update")

    companion object {
        /** Operations whose faulted request is the first one, before any input is consumed. */
        val beforeInput = entries.filterNot { it.afterInputIterator }
    }
}

private val chunks = listOf("first chunk ".encodeToByteArray(), "second chunk ".encodeToByteArray(), "third".encodeToByteArray())
private val macKey = ByteArray(32) { (it * 7 + 3).toByte() }
private val p256 = ECCurve.SECP_256_R_1

private val verifierKey: EcdsaPublicKey by lazy {
    KeyPairGenerator.getInstance("EC").run { initialize(ECGenParameterSpec("secp256r1")); generateKeyPair() }
        .public.toPublicKey() as EcdsaPublicKey
}

private suspend fun Operation.invoke(): Any = when (this) {
    Operation.DIGEST, Operation.DIGEST_UPLOAD -> Digest.SHA256.digest(chunks.asSequence())
    Operation.MAC, Operation.MAC_UPLOAD -> HMAC.SHA256.mac(macKey, chunks.asSequence())
    Operation.EPHEMERAL_SIGNER -> Signer.Ephemeral { ec { curve = p256 } }
    Operation.VERIFIER -> EcdsaAlgorithm(Digest.SHA256, p256).verifierFor(verifierKey)
}

/** Faults that make [Operation.faultedRequest] of this operation hit [fault] (the first `*-update` passes for uploads). */
private fun Operation.faults(fault: Fault): Array<Fault> = if (afterInputIterator) arrayOf(Fault.Pass, fault) else arrayOf(fault)

/** Asserts that [result] is correct and was produced by [hsm]. */
private fun Operation.shouldBeServedBy(result: Any, hsm: RemoteHsm) {
    when (this) {
        Operation.DIGEST, Operation.DIGEST_UPLOAD -> {
            (result as ByteArray) shouldBe MessageDigest.getInstance("SHA-256").digest(chunks.fold(ByteArray(0)) { a, b -> a + b })
            hsm.sessions.any { it.op == "digest" && it.finished } shouldBe true
        }
        Operation.MAC, Operation.MAC_UPLOAD -> {
            (result as ByteArray) shouldBe Mac.getInstance("HmacSHA256").run {
                init(SecretKeySpec(macKey, "HmacSHA256")); doFinal(chunks.fold(ByteArray(0)) { a, b -> a + b })
            }
            hsm.sessions.any { it.op == "hmac" && it.finished } shouldBe true
        }
        Operation.EPHEMERAL_SIGNER -> result.shouldBeInstanceOf<RemoteEcdsaSigner>().hsm shouldBeSameInstanceAs hsm
        Operation.VERIFIER -> result.shouldBeInstanceOf<RemoteEcdsaVerifier>().hsm shouldBeSameInstanceAs hsm
    }
}

// ------------------------------------------------------------------------------------------------ throwables

/** Throwable kinds a provider (or its transport) can throw. Factories create a fresh instance per call. */
internal enum class ThrownKind(val label: String, val create: () -> Throwable, val fatal: Boolean) {
    CANCELLATION("CancellationException", { CancellationException("provider-side cancellation") }, true),
    TIMEOUT_CANCELLATION("cancellation from an expired timeout", { expiredTimeout() }, true),
    INTERRUPTION("InterruptedException", { InterruptedException("provider thread interrupted") }, true),
    OUT_OF_MEMORY("OutOfMemoryError", { OutOfMemoryError("provider ran out of memory") }, true),
    STACK_OVERFLOW("StackOverflowError", { StackOverflowError("provider recursion") }, true),
    @Suppress("DEPRECATION")
    THREAD_DEATH("ThreadDeath", { ThreadDeath() }, true),
    LINKAGE("LinkageError", { NoClassDefFoundError("provider/MissingClass") }, true),
    ILLEGAL_STATE("IllegalStateException", { IllegalStateException("provider failed ordinarily") }, false),
    ASSERTION("AssertionError", { AssertionError("provider assertion failed") }, false);
}

/** A genuine [TimeoutCancellationException] (its constructor is internal), as an expired `withTimeout` produces it. */
private fun expiredTimeout(): TimeoutCancellationException = runBlocking {
    try {
        withTimeout(1.milliseconds) { delay(10.seconds) }
        error("withTimeout did not expire")
    } catch (e: TimeoutCancellationException) {
        e
    }
}

// ------------------------------------------------------------------------------------------------ observers and providers

/**
 * Registered between the secondary (older) and the primary (newer) provider: counts whether lookup moved on past the
 * primary. It counts before any suspension point, so even a lookup that continues in a cancelled coroutine is seen.
 */
private class LookupProbe : DigestOperationProvider, MessageAuthenticationCodeOperationProvider,
    InMemoryKeysProvider, SignatureVerifierProvider {
    val calls = AtomicInteger()
    override suspend fun doDigest(digest: Digest, data: Sequence<ByteArray>): ByteArray? { calls.incrementAndGet(); return null }
    override suspend fun doMAC(mac: MessageAuthenticationCode, key: ByteArray, message: Sequence<ByteArray>): ByteArray? {
        calls.incrementAndGet(); return null
    }
    override suspend fun makeEphemeralSigner(config: EphemeralSignerConfiguration): Signer.WithExportableKey? {
        calls.incrementAndGet(); return null
    }
    override suspend fun createSignerForKey(
        algorithm: SignatureAlgorithm, privateKey: PrivateKey.WithPublicKey, config: InMemorySignerConfiguration,
    ): Signer.WithExportableKey? { calls.incrementAndGet(); return null }
    override suspend fun verifierFor(algorithm: SignatureAlgorithm, key: PublicKey, config: VerifierConfiguration): SignatureVerifier? {
        calls.incrementAndGet(); return null
    }

    fun register() {
        ServiceLoader.register<DigestOperationProvider>(this)
        ServiceLoader.register<MessageAuthenticationCodeOperationProvider>(this)
        ServiceLoader.register<InMemoryKeysProvider>(this)
        ServiceLoader.register<SignatureVerifierProvider>(this)
    }
}

/**
 * A digest provider that follows the documented pattern for a provider-owned deadline literally: `withTimeoutOrNull`
 * around the remote request, and an elapsed deadline turned into an ordinary failure ([IOException]).
 */
private class DeadlineDigestProvider(private val hsm: RemoteHsm, private val deadline: Duration) : DigestOperationProvider {
    override suspend fun doDigest(digest: Digest, data: Sequence<ByteArray>): ByteArray? {
        if (digest != Digest.SHA256) return null
        val init = withTimeoutOrNull(deadline) { hsm.call("digest-init", "alg" to "SHA-256") }
            ?: throw IOException(DEADLINE_MESSAGE)
        val session = init.str("session")
        for (chunk in data) {
            val _ = hsm.call("digest-update", "session" to session, "data" to chunk)
        }
        return hsm.call("digest-final", "session" to session).bytes("value")
    }

    companion object {
        const val DEADLINE_MESSAGE = "remote HSM did not answer within the provider's deadline"
    }
}

/** What a scenario works with: the newest provider ([primary]), the older [secondary], and the [probe] between them. */
private class Env(val primary: RemoteHsm, val secondary: RemoteHsm, val probe: LookupProbe, val scope: CoroutineScope) {
    fun assertLookupStopped() {
        withClue("lookup continued past the primary provider") { probe.calls.get() shouldBe 0 }
        withClue("the secondary HSM was contacted: ${secondary.log}") { secondary.log.shouldBeEmpty() }
    }

    fun assertCallerActive() = withClue("the caller's coroutine must still be active") { scope.isActive shouldBe true }
}

/**
 * Runs [block] against the current (fresh, isolated) registry: Supreme's built-ins (oldest, if [builtIns]), the
 * secondary HSM, the probe, and then [registerPrimary] (newest, tried first; by default the primary HSM's providers).
 * Both HSMs are closed afterwards.
 */
private fun scenario(
    primaryTimeout: Duration? = null,
    translatePrimaryTimeout: Boolean = true,
    builtIns: Boolean = true,
    withSecondary: Boolean = true,
    registerPrimary: (RemoteHsm) -> Unit = { it.registerAsProviders() },
    block: suspend CoroutineScope.(Env) -> Unit,
) {
    RemoteHsm("secondary").use { secondary ->
        RemoteHsm("primary", providerTimeout = primaryTimeout, translateProviderTimeout = translatePrimaryTimeout).use { primary ->
            if (builtIns) Signum.installSupreme()
            if (withSecondary) secondary.registerAsProviders()
            val probe = LookupProbe().also { it.register() }
            registerPrimary(primary)
            runBlocking { block(Env(primary, secondary, probe, this)) }
        }
    }
    val _ = Thread.interrupted() // never leave an interrupt flag behind in the shared worker thread
}

/** Runs [block] and returns what it threw, or `null`. Captures everything, cancellation and errors included. */
private suspend fun thrownBy(block: suspend () -> Unit): Throwable? = try {
    block(); null
} catch (t: Throwable) {
    t
}

private val providerDeadline = 100.milliseconds
private val serverLatency = 20.seconds

// ------------------------------------------------------------------------------------------------ scenarios

/** Each method runs in a fresh class loader (fresh provider registry) via `isolatedScenario`; assertions run inside. */
internal object CancellationScenarios {

    /** A provider throws [kind] on the faulted request; checks propagation (same instance) or, if non-fatal, failover. */
    @JvmStatic fun providerThrows(operation: String, kind: String) = scenario { env ->
        val op = Operation.valueOf(operation)
        val thrownKind = ThrownKind.valueOf(kind)
        val thrown = thrownKind.create()
        val originalCause = thrown.cause
        env.primary.inject(op.faultedRequest, *op.faults(Fault.Throw { thrown }))

        val caught = thrownBy {
            val result = op.invoke()
            if (!thrownKind.fatal) op.shouldBeServedBy(result, env.secondary)
        }

        if (thrownKind.fatal) {
            withClue("expected the provider's ${thrownKind.label} to propagate, got $caught") {
                caught shouldBeSameInstanceAs thrown
            }
            thrown.suppressed.toList().shouldBeEmpty()
            thrown.cause shouldBeSameInstanceAs originalCause
            env.assertLookupStopped()
            env.assertCallerActive()
        } else {
            withClue("a non-fatal failure must let the next provider serve, got $caught") { caught.shouldBeNull() }
            env.probe.calls.get() shouldBe 1
        }
    }

    /**
     * The caller's coroutine is cancelled while the primary's request is held in flight. With [providerOwnsDeadline],
     * the provider also runs (and translates) a long deadline of its own, which must not swallow the caller's cancellation.
     */
    @JvmStatic fun callerCancelledInFlight(operation: String, providerOwnsDeadline: String) = scenario(
        primaryTimeout = if (providerOwnsDeadline.toBooleanStrict()) 30.seconds else null,
        translatePrimaryTimeout = true,
    ) { env ->
        val op = Operation.valueOf(operation)
        val gate = Fault.Gate()
        env.primary.inject(op.faultedRequest, *op.faults(gate))

        val call = async(Dispatchers.Default) { op.invoke() }
        withTimeout(10.seconds) { gate.reached.await() }
        call.cancel()
        withTimeout(10.seconds) { call.join() }
        val _ = gate.gate.complete(Unit)

        call.isCancelled shouldBe true
        // the caller's cancellation, not a translated or replaced failure
        val ending = call.getCompletionExceptionOrNull().shouldBeInstanceOf<CancellationException>()
        (ending is TimeoutCancellationException) shouldBe false
        env.assertLookupStopped()
        val held = env.primary.log.last { it.op == op.faultedRequest }
        withClue("the HSM should see the held request abandoned: ${env.primary.log}") {
            held.awaitOutcome(Outcome.ABANDONED) shouldBe Outcome.ABANDONED
        }
        env.assertCallerActive()
    }

    /** The caller's own `withTimeout` expires while a provider with a longer, translated deadline waits for the HSM. */
    @JvmStatic fun callerDeadlineBeatsProviderDeadline(operation: String) =
        scenario(primaryTimeout = 30.seconds, translatePrimaryTimeout = true) { env ->
            val op = Operation.valueOf(operation)
            val gate = Fault.Gate()
            env.primary.inject(op.faultedRequest, *op.faults(gate))

            val caught = thrownBy { withTimeout(300.milliseconds) { val _ = op.invoke() } }
            val _ = gate.gate.complete(Unit)

            gate.reached.isCompleted shouldBe true
            withClue("expected the caller's own timeout, not the provider's translated failure, got $caught") {
                caught.shouldBeInstanceOf<TimeoutCancellationException>()
            }
            env.assertLookupStopped()
            env.primary.log.last { it.op == op.faultedRequest }
                .awaitOutcome(Outcome.ABANDONED) shouldBe Outcome.ABANDONED
            env.assertCallerActive()
        }

    /** The primary's own deadline expires and the provider translates it into an ordinary failure. */
    @JvmStatic fun translatedProviderDeadlineFailsOver(operation: String) =
        scenario(primaryTimeout = providerDeadline, translatePrimaryTimeout = true) { env ->
            val op = Operation.valueOf(operation)
            env.primary.inject(op.faultedRequest, Fault.Delay(serverLatency))

            val started = System.nanoTime()
            val result = op.invoke()
            val elapsedMs = (System.nanoTime() - started) / 1_000_000

            op.shouldBeServedBy(result, env.secondary)
            withClue("lookup did not move on after the deadline") { env.probe.calls.get() shouldBe 1 }
            env.primary.log.map { it.op } shouldBe listOf(op.faultedRequest)
            withClue("the HSM should see the expired request abandoned") {
                env.primary.log.single().awaitOutcome(Outcome.ABANDONED) shouldBe Outcome.ABANDONED
            }
            env.secondary.log.size shouldBeGreaterThan 0
            withClue("the expired request must not hold up the operation") { elapsedMs shouldBeLessThan 10_000L }
            env.assertCallerActive()
        }

    /** The documented pattern verbatim: `withTimeoutOrNull` around the request, elapsed deadline thrown as [IOException]. */
    @JvmStatic fun withTimeoutOrNullDeadlineFailsOver() = scenario(registerPrimary = {
        ServiceLoader.register<DigestOperationProvider>(DeadlineDigestProvider(it, providerDeadline))
    }) { env ->
        env.primary.inject("digest-init", Fault.Delay(serverLatency))

        val result = Operation.DIGEST.invoke()

        Operation.DIGEST.shouldBeServedBy(result, env.secondary)
        env.probe.calls.get() shouldBe 1
        env.primary.log.single { it.op == "digest-init" }
            .awaitOutcome(Outcome.ABANDONED) shouldBe Outcome.ABANDONED
        env.assertCallerActive()
    }

    /** The primary's own deadline expires and the provider leaks the timeout cancellation. */
    @JvmStatic fun leakedProviderDeadlineStopsLookup(operation: String) =
        scenario(primaryTimeout = providerDeadline, translatePrimaryTimeout = false) { env ->
            val op = Operation.valueOf(operation)
            env.primary.inject(op.faultedRequest, Fault.Delay(serverLatency))

            val caught = thrownBy { val _ = op.invoke() }

            withClue("expected the leaked TimeoutCancellationException, got $caught") {
                caught.shouldBeInstanceOf<TimeoutCancellationException>()
            }
            env.assertLookupStopped()
            withClue("the caller's job was never cancelled") { env.assertCallerActive() }
        }

    /** Like [leakedProviderDeadlineStopsLookup], but the caller is a launched coroutine that does not catch. */
    @JvmStatic fun leakedProviderDeadlineEndsCallerSilently(operation: String) =
        scenario(primaryTimeout = providerDeadline, translatePrimaryTimeout = false) { env ->
            val op = Operation.valueOf(operation)
            env.primary.inject(op.faultedRequest, Fault.Delay(serverLatency))

            var finished = false
            val caller = launch(Dispatchers.Default) { val _ = op.invoke(); finished = true }
            withTimeout(10.seconds) { caller.join() }

            finished shouldBe false
            withClue("the launched caller ends as cancelled although nobody cancelled it") { caller.isCancelled shouldBe true }
            withClue("the failure does not surface to the parent") { env.assertCallerActive() }
            env.assertLookupStopped()
        }

    /** Both providers fail; the exhaustion diagnostic carries each provider's message and keeps the failures. */
    @JvmStatic fun exhaustedLookupReportsProviderFailures() = scenario(builtIns = false) { env ->
        env.primary.inject("hmac-init", Fault.Http(HttpStatusCode.ServiceUnavailable))
        env.secondary.inject("hmac-init", Fault.Http(HttpStatusCode.BadGateway))

        val exhausted = shouldThrow<UnsupportedCryptoException> { val _ = Operation.MAC.invoke() }

        val message = exhausted.message.shouldNotBeNull()
        message shouldContain "primary: injected 503"
        message shouldContain "secondary: injected 502"
        val suppressed = exhausted.suppressed.toList()
        suppressed shouldHaveSize 2
        suppressed.map { it.shouldBeInstanceOf<ResponseException>().response.status } shouldContainExactlyInAnyOrder
            listOf(HttpStatusCode.ServiceUnavailable, HttpStatusCode.BadGateway)
    }

    /** A translated provider deadline, with nobody left to serve, reaches the caller unchanged in the diagnostic. */
    @JvmStatic fun translatedDeadlineReachesDiagnostics() = scenario(builtIns = false, withSecondary = false, registerPrimary = {
        ServiceLoader.register<DigestOperationProvider>(DeadlineDigestProvider(it, providerDeadline))
    }) { env ->
        env.primary.inject("digest-init", Fault.Delay(serverLatency))

        val exhausted = shouldThrow<UnsupportedCryptoException> { val _ = Operation.DIGEST.invoke() }

        exhausted.message.shouldNotBeNull() shouldContain DeadlineDigestProvider.DEADLINE_MESSAGE
        val failure = exhausted.suppressed.single().shouldBeInstanceOf<IOException>()
        failure::class shouldBe IOException::class
        failure.message shouldBe DeadlineDigestProvider.DEADLINE_MESSAGE
        env.probe.calls.get() shouldBe 1
        env.assertCallerActive()
    }
}
