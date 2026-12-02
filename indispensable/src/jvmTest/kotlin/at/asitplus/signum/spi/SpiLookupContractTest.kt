@file:OptIn(SignumInternals::class)

package at.asitplus.signum.spi

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.realSourceRepresentation
import at.asitplus.signum.indispensable.redactProviderFailure
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.IOException
import kotlin.coroutines.cancellation.CancellationException

private class Request {
    override fun toString(): String = error("lookup rendered the request")
}

private class Provider(private val block: () -> String?) {
    fun handle() = block()
}

private class Opaque(source: Any, failure: UnsupportedCryptoException) : ServiceLoader.UnknownShim(source, failure) {
    fun use(): Nothing = fails
}

val SpiLookupContractTest by testSuite {
    test("null and non-fatal failures reach the first provider that returns a result") {
        var laterCalled = false
        val providers = ServiceLoader.ServiceProviders("test", listOf(
            Provider { null },
            Provider { throw IOException("offline") },
            Provider { throw IllegalArgumentException("unsupported configuration") },
            Provider { "first result" },
            Provider {
                laterCalled = true
                "later result"
            },
        ))
        providers.get(Unit) { handle() } shouldBe "first result"
        laterCalled shouldBe false
    }

    test("exhaustion names the types and providers and retains their failures in order") {
        val offline = IOException("offline\nretry later")
        val invalid = IllegalArgumentException("invalid configuration")
        val providers = ServiceLoader.ServiceProviders("test", listOf(
            Provider { throw offline },
            Provider { null },
            Provider { throw invalid },
        ))
        val failure = shouldThrow<UnsupportedCryptoException> { providers.get(Request()) { handle() } }
        failure.message.orEmpty().lines() shouldBe listOf(
            "No loaded test supports the requested Request.",
            "- Provider reports: IOException: offline retry later",
            "- Provider reports: <no explicit error>",
            "- Provider reports: IllegalArgumentException: invalid configuration",
        )
        failure.suppressedExceptions shouldBe listOf(offline, invalid)
    }

    test("empty lookup points to provider initialization") {
        val providers = ServiceLoader.ServiceProviders<Provider>("test", emptyList())
        shouldThrow<UnsupportedCryptoException> { providers.get(Unit) { handle() } }
            .message.orEmpty() shouldContain "No test is loaded. Did you forget init()"
    }

    test("provider cancellation, interruption and fatal errors stop lookup unchanged") {
        fun assertStopsLookup(failure: Throwable) {
            var laterCalled = false
            val providers = ServiceLoader.ServiceProviders("test", listOf(
                Provider { throw failure },
                Provider {
                    laterCalled = true
                    null
                },
            ))
            shouldThrow<Throwable> { providers.get(Unit) { handle() } } shouldBeSameInstanceAs failure
            laterCalled shouldBe false
        }

        val cancellation = CancellationException("provider cancelled")
        currentCoroutineContext().isActive shouldBe true
        assertStopsLookup(cancellation)
        assertStopsLookup(InterruptedException("interrupted"))
        assertStopsLookup(LinkageError("linkage failure"))

        coroutineScope {
            launch {
                currentCoroutineContext().cancel(cancellation)
                assertStopsLookup(cancellation)
            }
        }
    }

    test("opaque values retain lookup failures without rendering the source or diagnostics") {
        val diagnostic = IOException("private diagnostic")
        val providers = ServiceLoader.ServiceProviders("test", listOf(Provider { throw diagnostic }))
        val source = Request()
        val opaque = providers.getWithUnknown<Request, Any, Opaque>(source, ::Opaque) { handle() } as Opaque
        opaque.realSourceRepresentation shouldBeSameInstanceAs source
        opaque.lookupResult.suppressedExceptions.single() shouldBeSameInstanceAs diagnostic
        opaque.toString() shouldBe "Opaque(unsupported Request)"
        opaque.sourceRepresentation.toString() shouldBe "Request"
        shouldThrow<UnsupportedCryptoException> { opaque.use() }.message.orEmpty() shouldNotContain "private diagnostic"
    }

    test("redaction keeps only the supplied description and preserves cancellation") {
        val secret = IOException("secret message", IllegalArgumentException("secret cause")).apply {
            addSuppressed(IllegalStateException("secret suppressed failure"))
        }
        val safe = shouldThrow<IllegalArgumentException> {
            redactProviderFailure("Cannot decode key") { throw secret }
        }
        safe.message shouldBe "Cannot decode key"
        safe.cause shouldBe null
        safe.suppressedExceptions shouldBe emptyList()

        val cancellation = CancellationException("cancelled")
        shouldThrow<CancellationException> { redactProviderFailure("Cannot decode key") { throw cancellation } }
            .shouldBeSameInstanceAs(cancellation)
    }
}
