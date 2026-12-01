@file:OptIn(SignumInternals::class)

package at.asitplus.signum.spi

import at.asitplus.signum.MalformedEncodingException
import at.asitplus.signum.ProviderOperationFailed
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.ECCurveProvider
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withTimeout
import kotlin.time.Duration.Companion.milliseconds
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.io.IOException

/** A test-only opaque value, built by `getWithUnknown`. */
class TestShim(source: String, failure: UnsupportedCryptoException) : ServiceLoader.UnknownShim(source, failure) {
    fun use(): Nothing = fails
}

// private service interfaces for the scenarios that must touch the global registry: one unique KClass each
interface P1Spi : TestSpi
interface P2Spi : TestSpi
interface P5Root : TestSpi
interface P5Spi : P5Root

class P1First(log: CallLog) : ScriptedProvider(log, listOf(Step.Return("first")))
class P1Second(log: CallLog) : ScriptedProvider(log, listOf(Step.Return("second")))
class P2Impl(log: CallLog) : ScriptedProvider(log, listOf(Step.ReturnNull)), P2Spi
class P5Impl(log: CallLog) : ScriptedProvider(log, listOf(Step.Return("found"))), P5Spi

private class P1FirstImpl(log: CallLog) : P1Spi, TestSpi by P1First(log)
private class P1SecondImpl(log: CallLog) : P1Spi, TestSpi by P1Second(log)

/** A curve provider that is inert unless the current thread arms it, so that concurrent suites never see it. */
private object N1CurveProvider : ECCurveProvider {
    val failure = ThreadLocal<Throwable?>()
    override val curves: Iterable<ECCurve>
        get() = failure.get()?.let { throw it } ?: emptyList()
}

/** Asserts the safe-diagnostics contract: no cause, no suppressed exceptions, no canary anywhere. */
private fun Throwable.shouldBeSafe() {
    cause shouldBe null
    suppressed.toList().shouldBeEmpty()
    Canary.containsCanary(this) shouldBe false
}

/** A provider that translates its own timeout at the boundary that created it; caller cancellation takes precedence. */
private suspend fun ownTimeoutTranslated(): Nothing = try {
    FailureZoo.realTimeout()
} catch (timeout: TimeoutCancellationException) {
    currentCoroutineContext().ensureActive()
    throw ProviderOperationFailed("TestSpi request", "ProviderA", "timeout")
}

/**
 * The provider selection contract of `ServiceLoader.ServiceProviders` (SPI_FIX_PLAN.md, "Provider contract"),
 * asserted on private provider lists through the public lookup entry points.
 */
val SpiLookupContractTest by testSuite {

    ServiceLoader.register<ECCurveProvider>(N1CurveProvider)

    // ---------------------------------------------------------------- gadget sanity
    test("Gadget: inputs and canary behave as advertised") {
        val data = byteArrayOf(1, 2, 3, 4)
        val once = Inputs.onceSequence(data)
        once.toList() shouldBe data.toList()
        shouldThrow<IllegalStateException> { once.toList() }

        val stream = Inputs.streamSequence(data)
        stream.take(2).toList() shouldBe listOf<Byte>(1, 2)
        stream.toList() shouldBe listOf<Byte>(3, 4)

        Inputs.reiterableSequence(data).let { it.toList() shouldBe it.toList() }

        Canary.containsCanary(IllegalStateException("x ${Canary.hex}")) shouldBe true
        Canary.containsCanary(IllegalStateException("x ${Canary.decimal}")) shouldBe true
        Canary.containsCanary(IllegalStateException("x ${Canary.base64}")) shouldBe true
        Canary.containsCanary(IllegalStateException("harmless", IllegalStateException(Canary.TOKEN))) shouldBe true
        Canary.containsCanary(IllegalStateException("harmless").apply { addSuppressed(Error(Canary.hex)) }) shouldBe true
        Canary.containsCanary(IllegalStateException("harmless")) shouldBe false
    }

    // ---------------------------------------------------------------- D: selection
    test("D1 an early null declines and the next provider completes the operation") {
        val log = CallLog()
        val p = providers(ProviderA(log, Step.ReturnNull), ProviderB(log, Step.Return("v")))
        p.lookup("key") shouldBe "v"
        log.entered shouldContainExactly listOf("ProviderA", "ProviderB")
    }

    test("D2 an early UnsupportedCryptoException declines and the next provider completes the operation") {
        val log = CallLog()
        val p = providers(ProviderA(log, Step.Throw(FailureZoo.unsupported())), ProviderB(log, Step.Return("v")))
        p.lookup("key") shouldBe "v"
        log.entered shouldContainExactly listOf("ProviderA", "ProviderB")
    }

    test("D3 a key mismatch (IllegalArgumentException) is terminal: ProviderOperationFailed, later providers untouched") {
        val log = CallLog()
        val p = providers(ProviderA(log, Step.Throw(FailureZoo.illegalArgument())), ProviderB(log, Step.Return("v")))
        shouldThrow<ProviderOperationFailed> { p.lookup("key") }.shouldBeSafe()
        log.entered shouldContainExactly listOf("ProviderA")
    }

    test("D4 exhaustion is a safe UnsupportedCryptoException naming the declining providers only") {
        val log = CallLog()
        val p = providers(
            ProviderA(log, Step.ReturnNull),
            ProviderB(log, Step.Throw(UnsupportedCryptoException("cannot handle ${Canary.TOKEN}"))),
            ProviderC(log, Step.Throw(UnsupportedCryptoException("inner", IOException(Canary.hex)))),
        )
        val e = shouldThrow<UnsupportedCryptoException> { p.lookup("input ${Canary.TOKEN}") }
        e.shouldBeSafe()
        e.message shouldContain "ProviderA"
        e.message shouldContain "ProviderB"
        e.message shouldContain "ProviderC"
        log.entered shouldContainExactly listOf("ProviderA", "ProviderB", "ProviderC")
    }

    test("D4 malformed public data is a decline that a later provider can recover") {
        val log = CallLog()
        val p = providers(
            ProviderA(log, Step.Throw(MalformedEncodingException("bad length in tag 0x30"))),
            ProviderB(log, Step.Return("recovered")),
        )
        p.lookup("key") shouldBe "recovered"
        log.entered shouldContainExactly listOf("ProviderA", "ProviderB")
    }

    test("D4 exhaustion after malformed public data keeps the parser's message and cause, and nothing else") {
        val log = CallLog()
        val malformed = MalformedEncodingException("bad length in tag 0x30")
        val p = providers(
            ProviderA(log, Step.Throw(UnsupportedCryptoException("auth context ${Canary.TOKEN}"))),
            ProviderB(log, Step.Throw(malformed)),
            ProviderC(log, Step.ReturnNull),
        )
        val value = p.getWithUnknown<String, Any, TestShim>("raw", ::TestShim) { load(it, null) }
            .shouldBeInstanceOf<TestShim>()
        val diagnostic = shouldThrow<UnsupportedCryptoException> { value.use() }
        diagnostic.cause shouldBeSameInstanceAs malformed
        diagnostic.message shouldContain "bad length in tag 0x30"
        diagnostic.suppressed.toList().shouldBeEmpty()
        Canary.containsCanary(diagnostic) shouldBe false
    }

    test("D5 an empty registry is exhaustion: UnsupportedCryptoException") {
        shouldThrow<UnsupportedCryptoException> { providers(className = "EmptySpi").lookup("key") }.shouldBeSafe()
    }

    test("D6 the first successful result wins; later providers are never invoked") {
        val log = CallLog()
        val p = providers(ProviderA(log, Step.Return("a")), ProviderB(log, Step.Return("b")))
        p.lookup("key") shouldBe "a"
        log.entered shouldContainExactly listOf("ProviderA")
    }

    test("D7 an Unknown input rethrows its stored lookup result without consulting any provider") {
        val log = CallLog()
        val stored = UnsupportedCryptoException("earlier failure")
        val shim = TestShim("raw", stored)
        val p = providers(ProviderA(log, Step.Return("a")))
        shouldThrow<UnsupportedCryptoException> { p.lookup(shim) } shouldBeSameInstanceAs stored
        log.entries.shouldBeEmpty()
    }

    test("D8 a non-local return from the lookup block leaves the lookup; nothing after it runs") {
        val log = CallLog()
        val p = providers(ProviderA(log, Step.ReturnNull), ProviderB(log, Step.Return("b")))
        suspend fun early(): String {
            val _ = p.get<String, Any>("key") {
                log.record("loadBlock", "enter")
                return "early"
            }
            return "not reached"
        }
        early() shouldBe "early"
        log.entries shouldContainExactly listOf(CallLog.Entry("loadBlock", "enter"))
    }

    // ---------------------------------------------------------------- E: failure
    test("E1 an ordinary backend failure (IOException) is terminal: safe ProviderOperationFailed, later providers untouched") {
        val log = CallLog()
        val p = providers(
            ProviderA(log, Step.Throw(IOException("remote HSM unreachable, token ${Canary.TOKEN}"))),
            ProviderB(log, Step.Return("v")),
        )
        shouldThrow<ProviderOperationFailed> { p.lookup("key") }.shouldBeSafe()
        log.entered shouldContainExactly listOf("ProviderA")
    }

    test("E6 an explicit ProviderOperationFailed escapes unchanged, like cancellation; later providers untouched") {
        val log = CallLog()
        val explicit = ProviderOperationFailed("TestSpi request", "ProviderA", message = "hardware REQUIRED but missing")
        val p = providers(ProviderA(log, Step.Throw(explicit)), ProviderB(log, Step.Return("software")))
        shouldThrow<ProviderOperationFailed> { p.lookup("key") } shouldBeSameInstanceAs explicit
        log.entered shouldContainExactly listOf("ProviderA")
    }

    test("E8 diagnostics never render the input or provider messages: hostile toString and message getters cannot break the outcome") {
        val log = CallLog()
        // exhaustion with an input whose toString throws
        val p1 = providers(ProviderA(log, Step.ReturnNull))
        shouldThrow<UnsupportedCryptoException> { p1.lookup(FailureZoo.ThrowingToString()) }.shouldBeSafe()
        // a terminal failure whose message getter throws
        val p2 = providers(ProviderA(log, Step.Throw(FailureZoo.ThrowingMessage())), ProviderB(log, Step.Return("b")))
        shouldThrow<ProviderOperationFailed> { p2.lookup("key") }.shouldBeSafe()
        // a terminal failure on an input whose toString throws
        val p3 = providers(ProviderA(log, Step.Throw(IOException("x"))))
        shouldThrow<ProviderOperationFailed> { p3.lookup(FailureZoo.ThrowingToString()) }.shouldBeSafe()
    }

    // ---------------------------------------------------------------- C: cancellation and fatal errors
    test("C1 caller cancellation propagates unchanged; later providers untouched") {
        val log = CallLog()
        val c = FailureZoo.cancellation()
        val p = providers(ProviderA(log, Step.Throw(c)), ProviderB(log, Step.Return("b")))
        shouldThrow<CancellationException> { p.lookup("key") } shouldBeSameInstanceAs c
        log.entered shouldContainExactly listOf("ProviderA")
    }

    test("C2 a provider-owned timeout translated at its boundary is terminal while the caller stays active") {
        val log = CallLog()
        val p = providers(ProviderA(log, Step.Run { ownTimeoutTranslated() }), ProviderB(log, Step.Return("b")))
        shouldThrow<ProviderOperationFailed> { p.lookup("key") }
        currentCoroutineContext().ensureActive()
        log.entered shouldContainExactly listOf("ProviderA")
    }

    test("C2 suspending dispatch: a provider's own untranslated timeout is terminal while the caller stays active") {
        val log = CallLog()
        val p = providers(ProviderA(log, Step.Run { FailureZoo.realTimeout() }), ProviderB(log, Step.Return("b")))
        shouldThrow<ProviderOperationFailed> { p.lookupSuspending("key") }.shouldBeSafe()
        currentCoroutineContext().ensureActive()
        log.entered shouldContainExactly listOf("ProviderA")
    }

    test("C2 suspending dispatch: a provider cancelling its own internal scope is terminal while the caller stays active") {
        val log = CallLog()
        val p = providers(
            ProviderA(log, Step.Throw(CancellationException("internal scope cancelled"))),
            ProviderB(log, Step.Return("b")),
        )
        shouldThrow<ProviderOperationFailed> { p.lookupSuspending("key") }.shouldBeSafe()
        log.entered shouldContainExactly listOf("ProviderA")
    }

    test("C3 suspending dispatch: caller cancellation takes precedence and propagates unchanged") {
        val log = CallLog()
        val gate = CompletableDeferred<Unit>()
        val p = providers(ProviderA(log, Step.SuspendUntil(gate)), ProviderB(log, Step.Return("b")))
        coroutineScope {
            val lookup = async(start = CoroutineStart.UNDISPATCHED) { p.lookupSuspending("key") }
            log.count("ProviderA", "suspend") shouldBe 1
            lookup.cancel()
            shouldThrow<CancellationException> { lookup.await() }
        }
        log.entered shouldContainExactly listOf("ProviderA")
    }

    test("C3 suspending dispatch: the caller's own withTimeout around the lookup propagates as cancellation") {
        val log = CallLog()
        val p = providers(ProviderA(log, Step.Run { awaitCancellation() }), ProviderB(log, Step.Return("b")))
        shouldThrow<TimeoutCancellationException> {
            withTimeout(20.milliseconds) { p.lookupSuspending("key") }
        }
        log.entered shouldContainExactly listOf("ProviderA")
    }

    test("C4 fatal errors propagate unchanged and abort the lookup") {
        listOf<Throwable>(FailureZoo.noClassDefFound(), FailureZoo.outOfMemory(), FailureZoo.stackOverflow()).forEach { fatal ->
            val log = CallLog()
            val p = providers(ProviderA(log, Step.Throw(fatal)), ProviderB(log, Step.Return("b")))
            shouldThrow<Throwable> { p.lookup("key") } shouldBeSameInstanceAs fatal
            log.entered shouldContainExactly listOf("ProviderA")
        }
    }

    test("C6 getWithUnknown propagates cancellation, fatal errors and terminal failures; none becomes Unknown") {
        val explicit = ProviderOperationFailed("TestSpi decode", "ProviderA")
        listOf<Throwable>(FailureZoo.cancellation(), FailureZoo.noClassDefFound(), FailureZoo.outOfMemory(), explicit).forEach { abort ->
            val log = CallLog()
            val p = providers(ProviderA(log, Step.Throw(abort)), ProviderB(log, Step.Return("b")))
            shouldThrow<Throwable> {
                p.getWithUnknown<String, Any, TestShim>("raw", ::TestShim) { load(it, null) }
            } shouldBeSameInstanceAs abort
            log.entered shouldContainExactly listOf("ProviderA")
        }
    }

    // ---------------------------------------------------------------- L: nested lookups
    test("L1 an UnsupportedCryptoException escaping a nested lookup declines the outer request; the next provider is tried") {
        val log = CallLog()
        val inner = providers(ProviderC(log, Step.ReturnNull), className = "InnerSpi")
        val outer = providers(
            ProviderA(log, Step.Run { what -> val _ = inner.lookup(what as String) }),
            ProviderB(log, Step.Return("outer")),
        )
        outer.lookup("key") shouldBe "outer"
        log.entered shouldContainExactly listOf("ProviderA", "ProviderC", "ProviderB")
    }

    test("L1 a missing mandatory dependency translated by the adapter is terminal; selection stops") {
        val log = CallLog()
        val inner = providers(ProviderC(log, Step.ReturnNull), className = "InnerSpi")
        val outer = providers(
            ProviderA(log, Step.Run { what ->
                try {
                    val _ = inner.lookup(what as String)
                } catch (_: UnsupportedCryptoException) {
                    throw ProviderOperationFailed("TestSpi request", "ProviderA", message = "mandatory InnerSpi missing")
                }
            }),
            ProviderB(log, Step.Return("outer")),
        )
        shouldThrow<ProviderOperationFailed> { outer.lookup("key") }
        log.entered shouldContainExactly listOf("ProviderA", "ProviderC")
    }

    test("L1 a terminal failure in a nested lookup stays terminal for the outer request") {
        val log = CallLog()
        val inner = providers(ProviderC(log, Step.Throw(IOException("down"))), className = "InnerSpi")
        val outer = providers(
            ProviderA(log, Step.Run { what -> val _ = inner.lookup(what as String) }),
            ProviderB(log, Step.Return("outer")),
        )
        shouldThrow<ProviderOperationFailed> { outer.lookup("key") }.shouldBeSafe()
        log.entered shouldContainExactly listOf("ProviderA", "ProviderC")
    }

    test("L2 a provider recursing into its own lookup overflows the stack; the StackOverflowError propagates") {
        val log = CallLog()
        lateinit var list: ServiceLoader.ServiceProviders<TestSpi>
        var depth = 0
        list = providers(ProviderA(log, Step.Run { what ->
            if (++depth > 1_000_000) error("recursion cap reached without StackOverflowError")
            val _ = list.lookup(what as String)
        }))
        shouldThrow<StackOverflowError> { list.lookup("key") }
        (depth > 10) shouldBe true
    }

    // ---------------------------------------------------------------- U: unknown values
    test("U1 a backend failure during decode is terminal and never becomes an Unknown value") {
        val log = CallLog()
        val p = providers(ProviderA(log, Step.Throw(FailureZoo.ioException())), ProviderB(log, Step.Return("b")))
        shouldThrow<ProviderOperationFailed> {
            p.getWithUnknown<String, Any, TestShim>("raw", ::TestShim) { load(it, null) }
        }.shouldBeSafe()
        log.entered shouldContainExactly listOf("ProviderA")
    }

    test("U2 an Unknown value keeps its source for round trips but renders and retains only safe metadata") {
        val log = CallLog()
        val source = "raw ${Canary.hex}"
        val p = providers(
            ProviderA(log, Step.Throw(UnsupportedCryptoException("auth context ${Canary.TOKEN}"))),
            ProviderB(log, Step.ReturnNull),
        )
        val value = p.getWithUnknown<String, Any, TestShim>(source, ::TestShim) { load(it, null) }
            .shouldBeInstanceOf<TestShim>()
        value.sourceRepresentation.x shouldBe source
        value.toString() shouldNotContain Canary.hex
        value.toString() shouldNotContain Canary.TOKEN
        value.lookupResult.shouldBeSafe()
        shouldThrow<UnsupportedCryptoException> { value.use() }.shouldBeSafe()
    }

    // ---------------------------------------------------------------- N: enumeration
    test("N1 enumeration is best effort: an ordinary provider failure is skipped, the other entries remain") {
        N1CurveProvider.failure.set(IOException("curve list unavailable"))
        try {
            ECCurve.entries shouldNotBe emptySet<ECCurve>()
            ECCurve.entries.contains(ECCurve.SECP_256_R_1) shouldBe true
        } finally {
            N1CurveProvider.failure.remove()
        }
    }

    test("N1 enumeration honours an explicit ProviderOperationFailed like cancellation") {
        val explicit = ProviderOperationFailed("ECCurveProvider curves", "N1CurveProvider")
        N1CurveProvider.failure.set(explicit)
        try {
            shouldThrow<ProviderOperationFailed> { ECCurve.entries } shouldBeSameInstanceAs explicit
        } finally {
            N1CurveProvider.failure.remove()
        }
    }

    test("N1 enumeration propagates cancellation") {
        val c = FailureZoo.cancellation()
        N1CurveProvider.failure.set(c)
        try {
            shouldThrow<CancellationException> { ECCurve.entries } shouldBeSameInstanceAs c
        } finally {
            N1CurveProvider.failure.remove()
        }
    }

    // ---------------------------------------------------------------- P: precedence (private interfaces)
    test("P1 the most recently registered provider is tried first") {
        val log = CallLog()
        ServiceLoader.register<P1Spi>(P1FirstImpl(log))
        ServiceLoader.register<P1Spi>(P1SecondImpl(log))
        ServiceLoader.load<P1Spi>().lookup("key") shouldBe "second"
        log.entered shouldContainExactly listOf("P1Second")
    }

    test("P2 registering the same instance twice consults it twice") {
        val log = CallLog()
        val impl = P2Impl(log)
        ServiceLoader.register<P2Spi>(impl)
        ServiceLoader.register<P2Spi>(impl)
        shouldThrow<UnsupportedCryptoException> { ServiceLoader.load<P2Spi>().lookup("key") }
        log.count("P2Impl") shouldBe 2
    }

    test("P5 providers are found only under the exact interface they were registered for") {
        val log = CallLog()
        val impl = P5Impl(log)
        ServiceLoader.register<P5Root>(impl)
        shouldThrow<UnsupportedCryptoException> { ServiceLoader.load<P5Spi>().lookup("key") }
        log.entries.shouldBeEmpty()
        ServiceLoader.load<P5Root>().lookup("key") shouldBe "found"
        shouldThrow<IllegalArgumentException> { ServiceLoader.register<P5Impl>(impl) }
    }
}
