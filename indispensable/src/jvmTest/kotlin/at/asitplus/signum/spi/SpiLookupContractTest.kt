@file:OptIn(SignumInternals::class)

package at.asitplus.signum.spi

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.realSourceRepresentation
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.IOException
import kotlin.coroutines.cancellation.CancellationException

private class Request {
    override fun toString(): String = error("lookup rendered the request")
}

private class Provider(private val block: () -> String?) {
    fun handle() = block()
}

private class Opaque(source: Any, failure: () -> UnsupportedCryptoException) : ServiceLoader.UnknownShim(source, failure) {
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

    test("exhaustion names the providers and their failures and retains the failures in order") {
        val offline = IOException("offline\nretry later")
        val invalid = IllegalArgumentException("invalid configuration")
        val providers = ServiceLoader.ServiceProviders("test", listOf(
            Provider { throw offline },
            Provider { null },
            Provider { throw invalid },
        ))
        val failure = shouldThrow<UnsupportedCryptoException> { providers.get(Request()) { handle() } }
        failure.message.orEmpty() shouldContain Provider::class.simpleName!!
        failure.message.orEmpty() shouldContain "offline"
        failure.suppressedExceptions shouldBe listOf(offline, invalid)
    }

    test("empty lookup names the service type without rendering the request") {
        val providers = ServiceLoader.ServiceProviders<Provider>("EmptyTestService", emptyList())
        // Request.toString() throws, so rendering the request would fail the lookup with a different exception.
        shouldThrow<UnsupportedCryptoException> { providers.get(Request()) { handle() } }
            .message.orEmpty() shouldContain "EmptyTestService"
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

    // With assertions enabled, coroutines may hand out a copy of the exception that has the original as its cause.
    test("exhaustion keeps its provider failures across coroutine boundaries, on the exception or its cause") {
        val offline = IOException("offline")
        val providers = ServiceLoader.ServiceProviders("test", listOf(Provider { throw offline }))
        val failure = shouldThrow<UnsupportedCryptoException> {
            withContext(Dispatchers.Default) { async { providers.get(Unit) { handle() } }.await() }
        }
        generateSequence<Throwable>(failure) { it.cause }.flatMap { it.suppressedExceptions }.single() shouldBeSameInstanceAs offline
    }

    test("opaque values retain the source and the lookup failure without rendering the source") {
        val diagnostic = IOException("private diagnostic")
        val providers = ServiceLoader.ServiceProviders("test", listOf(Provider { throw diagnostic }))
        val source = Request()
        val opaque = providers.getWithUnknown<Request, Any, Opaque>(source, ::Opaque) { handle() } as Opaque
        opaque.realSourceRepresentation shouldBeSameInstanceAs source
        opaque.lookupResult.suppressedExceptions.single() shouldBeSameInstanceAs diagnostic
        // Request.toString() throws, so these succeed only if the source contents are not rendered.
        opaque.toString() shouldContain Request::class.simpleName!!
        opaque.sourceRepresentation.toString() shouldContain Request::class.simpleName!!
        shouldThrow<UnsupportedCryptoException> { opaque.use() } shouldBeSameInstanceAs opaque.lookupResult
    }

    test("an opaque value rethrows its lookup failure without consulting providers") {
        var consulted = false
        val failed = ServiceLoader.ServiceProviders<Provider>("test", emptyList())
        val opaque = failed.getWithUnknown<Request, Any, Opaque>(Request(), ::Opaque) { handle() } as Opaque
        val providers = ServiceLoader.ServiceProviders("test", listOf(Provider {
            consulted = true
            "result"
        }))
        shouldThrow<UnsupportedCryptoException> { providers.get(opaque) { handle() } } shouldBeSameInstanceAs
            opaque.lookupResult
        consulted shouldBe false
    }


    test("an opaque value builds its lookup failure only when it is accessed") {
        var calls = 0
        val providers = ServiceLoader.ServiceProviders("test", listOf(Provider { calls++; null }))
        val opaque = providers.getWithUnknown<Request, Any, Opaque>(Request(), ::Opaque) { handle() } as Opaque
        calls shouldBe 1
        val _ = opaque.lookupResult
        calls shouldBe 2
        val _ = opaque.lookupResult
        calls shouldBe 2
    }

}
