package at.asitplus.signum.spi

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.UnsupportedCryptoException
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeSameInstanceAs
import java.io.IOException
import kotlin.coroutines.cancellation.CancellationException

val SpiLookupContractTest by testSuite {
    test("null and unsupported requests reach the first provider that returns a result") {
        val providers = ServiceLoader.ServiceProviders("test", listOf<() -> String?>(
            { null },
            { throw UnsupportedCryptoException("unsupported") },
            { "first result" },
            { error("a later provider was called") },
        ))
        providers.get(Unit) { this() } shouldBe "first result"
    }

    test("exhaustion carries only safe metadata") {
        val request = object {
            override fun toString(): String = error("lookup rendered the request")
        }
        val decline = UnsupportedCryptoException("private input", IOException("private cause")).apply {
            addSuppressed(IOException("private suppressed exception"))
        }
        val providers = ServiceLoader.ServiceProviders("test", listOf<() -> String?>({ throw decline }, { null }))
        val failure = shouldThrow<UnsupportedCryptoException> { providers.get(request) { this() } }
        failure.cause shouldBe null
        failure.suppressedExceptions shouldBe emptyList()
        failure.message.orEmpty().contains("private") shouldBe false
    }

    test("failures, cancellation, interruption and fatal errors leave lookup unchanged") {
        for (failure in listOf(
            IOException("backend unavailable"),
            CancellationException("cancelled"),
            InterruptedException("interrupted"),
            LinkageError("linkage failure"),
        )) {
            val providers = ServiceLoader.ServiceProviders("test", listOf<() -> String?>(
                { throw failure },
                { error("a later provider was called") },
            ))
            shouldThrow<Throwable> { providers.get(Unit) { this() } } shouldBeSameInstanceAs failure
        }
    }
}
