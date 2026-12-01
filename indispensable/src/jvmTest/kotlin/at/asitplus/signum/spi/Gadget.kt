@file:OptIn(SignumInternals::class)

package at.asitplus.signum.spi

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.withTimeout
import java.io.ByteArrayInputStream
import java.io.IOException
import java.math.BigInteger
import java.util.Base64
import java.util.IdentityHashMap
import kotlin.time.Duration.Companion.milliseconds

/**
 * Test gadget for characterizing `ServiceLoader.ServiceProviders.get` (Layer 1 of SPI_FALLTHROUGH_PLAN.md).
 * Nothing in here touches the global registry; Layer 2 can reuse the concepts (script steps, call log, failure zoo,
 * inputs, canary) with real providers.
 */

/** A private, test-only service interface. Lookups pass a key and an optional input sequence. */
interface TestSpi {
    suspend fun load(what: Any, input: Sequence<Byte>?): Any?
}

/** One step of a provider script. A script runs top to bottom within a single call; the first terminal step ends it. */
sealed interface Step {
    /** Terminal: return [value]. */
    class Return(val value: Any) : Step
    /** Terminal: decline by returning `null`. Also what a script falling off its end does. */
    data object ReturnNull : Step
    /** Terminal: throw [throwable] (the same instance on every call). */
    class Throw(val throwable: Throwable) : Step
    /** Suspend until [gate] completes. */
    class SuspendUntil(val gate: CompletableDeferred<Unit>) : Step
    /** Read [n] elements of the input sequence through a fresh iterator (the iterator is then abandoned). */
    class Consume(val n: Int) : Step
    /** Read the whole input sequence through a fresh iterator and remember it in [ScriptedProvider.observed]. */
    data object Observe : Step
    /** Write [label] to the call log. */
    class Effect(val label: String) : Step
    /** Run arbitrary suspending code, with the lookup key. */
    class Run(val block: suspend (what: Any) -> Unit) : Step
}

/** Ordered record of what providers did. Thread-safe. */
class CallLog {
    data class Entry(val provider: String, val step: String, val detail: String = "")

    private val recorded = mutableListOf<Entry>()
    fun record(provider: String, step: String, detail: String = "") =
        synchronized(recorded) { recorded += Entry(provider, step, detail) }

    val entries: List<Entry> get() = synchronized(recorded) { recorded.toList() }

    /** The providers entered, in order. */
    val entered: List<String> get() = entries.filter { it.step == "enter" }.map { it.provider }
    fun count(provider: String, step: String = "enter") = entries.count { it.provider == provider && it.step == step }
}

/**
 * A provider that follows a script. The class' simple name is what `get` prints in its aggregate message,
 * hence the named subclasses below.
 */
open class ScriptedProvider(
    private val log: CallLog,
    private val script: List<Step>,
) : TestSpi {
    val name: String get() = this::class.simpleName ?: "<anonymous>"
    var observed: List<Byte>? = null
        private set

    override suspend fun load(what: Any, input: Sequence<Byte>?): Any? {
        // never call what.toString(): some scenarios make it throw
        log.record(name, "enter", what::class.simpleName.orEmpty())
        for (step in script) when (step) {
            is Step.Return -> return step.value.also { log.record(name, "return") }
            Step.ReturnNull -> return null.also { log.record(name, "decline") }
            is Step.Throw -> {
                log.record(name, "throw", step.throwable::class.simpleName.orEmpty())
                throw step.throwable
            }
            is Step.SuspendUntil -> {
                log.record(name, "suspend")
                step.gate.await()
                log.record(name, "resume")
            }
            is Step.Consume -> {
                val read = input!!.iterator().let { iterator -> List(step.n) { iterator.next() } }
                log.record(name, "consume", read.joinToString(","))
            }
            Step.Observe -> {
                observed = input!!.toList()
                log.record(name, "observe", observed!!.joinToString(","))
            }
            is Step.Effect -> log.record(name, "effect", step.label)
            is Step.Run -> step.block(what)
        }
        log.record(name, "decline")
        return null
    }
}

class ProviderA(log: CallLog, vararg steps: Step) : ScriptedProvider(log, steps.toList())
class ProviderB(log: CallLog, vararg steps: Step) : ScriptedProvider(log, steps.toList())
class ProviderC(log: CallLog, vararg steps: Step) : ScriptedProvider(log, steps.toList())

/** Builds a provider list that is independent of the global registry. */
fun providers(vararg p: TestSpi, className: String = "TestSpi") =
    ServiceLoader.ServiceProviders<TestSpi>(className, p.toList())

/** The call every scenario makes: a plain `get`, with the key as the lookup subject. */
suspend inline fun <reified K> ServiceLoader.ServiceProviders<TestSpi>.lookup(what: K, input: Sequence<Byte>? = null): Any =
    get<K, Any>(what) { load(it as Any, input) }

/** The same lookup through the suspending dispatch, which classifies a provider's own cancellation. */
suspend inline fun <reified K> ServiceLoader.ServiceProviders<TestSpi>.lookupSuspending(what: K, input: Sequence<Byte>? = null): Any =
    getSuspending<K, Any>(what) { load(it as Any, input) }

/** One factory per throwable class used in the scenarios. */
object FailureZoo {
    fun ioException() = IOException("remote HSM unreachable")
    fun unsupported(message: String = "not mine") = UnsupportedCryptoException(message)
    class TerminalUnsupported(message: String) : UnsupportedCryptoException(message)
    fun terminalUnsupported() = TerminalUnsupported("hardware REQUIRED but missing")
    fun illegalArgument() = IllegalArgumentException("key does not match")
    fun cancellation() = kotlinx.coroutines.CancellationException("caller went away")
    fun noClassDefFound() = NoClassDefFoundError("org/example/OptionalDependency")
    fun outOfMemory() = OutOfMemoryError("pretend heap exhausted")
    fun stackOverflow() = StackOverflowError("pretend stack exhausted")
    fun interrupted() = InterruptedException("interrupted")

    /** A throwable whose `message` getter throws. */
    class ThrowingMessage : RuntimeException() {
        override val message: String? get() = throw IllegalStateException("message getter boom")
    }

    /** A lookup subject whose `toString` throws. */
    class ThrowingToString {
        override fun toString(): String = throw IllegalStateException("toString boom")
    }

    /** A real `TimeoutCancellationException`, produced by a real `withTimeout` that fires. */
    suspend fun realTimeout(): Nothing {
        withTimeout(20.milliseconds) { awaitCancellation() }
    }
}

/** Input sequences with different re-iteration behaviour. */
object Inputs {
    /** Can be iterated once; a second iteration throws `IllegalStateException`. */
    fun onceSequence(bytes: ByteArray): Sequence<Byte> = bytes.asSequence().constrainOnce()

    /** Stateful, like a stream: every new iteration continues where the previous one stopped (or was abandoned). */
    fun streamSequence(bytes: ByteArray, chunk: Int = 1): Sequence<Byte> {
        val stream = ByteArrayInputStream(bytes)
        return Sequence {
            iterator {
                while (true) {
                    val buf = stream.readNBytes(chunk)
                    if (buf.isEmpty()) break
                    yieldAll(buf.asList())
                }
            }
        }
    }

    fun reiterableSequence(bytes: ByteArray): Sequence<Byte> = bytes.asSequence()
}

/** A recognizable secret, and the means to look for it in diagnostics. */
object Canary {
    val bytes: ByteArray = ByteArray(32) { (0xA0 + it * 3).toByte() }
    val hex: String = bytes.joinToString("") { "%02x".format(it) }
    val decimal: String = BigInteger(1, bytes).toString()
    val base64: String = Base64.getEncoder().encodeToString(bytes)
    val base64NoPad: String = base64.trimEnd('=')
    val base64Url: String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    /** What a diagnostics author would paste: a token/endpoint-style string. */
    const val TOKEN = "s3cr3t-token-CANARY-7f3a"

    fun containsCanary(text: String?): Boolean {
        if (text == null) return false
        val lower = text.lowercase()
        return TOKEN in text || hex in lower || decimal in text || base64 in text || base64NoPad in text || base64Url in text
    }

    private fun safe(block: () -> String?): String? = try {
        block()
    } catch (_: Throwable) {
        null
    }

    /** Message, `toString()`, cause chain and suppressed exceptions, recursively. */
    fun containsCanary(t: Throwable, seen: MutableMap<Throwable, Unit> = IdentityHashMap()): Boolean {
        if (seen.put(t, Unit) != null) return false
        if (containsCanary(safe { t.message }) || containsCanary(safe { t.toString() })) return true
        t.cause?.let { if (containsCanary(it, seen)) return true }
        return t.suppressed.any { containsCanary(it, seen) }
    }

    fun assertNoCanary(t: Throwable) {
        check(!containsCanary(t)) { "canary leaked into diagnostics" }
    }
}
