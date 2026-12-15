package at.asitplus.signum.spi

import at.asitplus.signum.ServiceLoader
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import java.util.concurrent.atomic.AtomicInteger
import kotlin.reflect.KClass

/** Scoped to this file: no other suite registers or looks up these service types. */
private interface SentinelService { fun id(): String }
private object Sentinel : SentinelService { override fun id() = "sentinel" }

/** Distinct classes nobody else registers providers for: array classes of increasing dimension over [bases]. */
private fun freshServiceTypes(bases: List<Class<*>>, depth: Int): List<KClass<Any>> = buildList {
    for (base in bases) {
        var c: Class<*> = base
        repeat(depth) {
            c = java.lang.reflect.Array.newInstance(c, 0).javaClass
            @Suppress("UNCHECKED_CAST")
            add(c.kotlin as KClass<Any>)
        }
    }
}

/**
 * The registry is process-wide and copy-on-write: registrations and lookups on many threads at once never lose a
 * provider, and a lookup never sees a registration half-made.
 */
val ServiceLoaderConcurrencyTest by matrixSuite {

    "concurrent registrations and lookups never lose a registered provider" {
        ServiceLoader.register<SentinelService>(Sentinel)
        val missing = AtomicInteger()
        val fresh = freshServiceTypes(
            listOf(String::class.java, Long::class.javaObjectType, Thread::class.java, Any::class.java),
            depth = 100,
        )
        val writers = fresh.chunked(fresh.size / 8).map { chunk ->
            Thread {
                for (type in chunk) {
                    ServiceLoader.register(Any(), type)
                    if (ServiceLoader.load<SentinelService>().none()) missing.incrementAndGet()
                }
            }
        }
        val readers = List(4) {
            Thread {
                repeat(20_000) {
                    if (ServiceLoader.load<SentinelService>().none()) missing.incrementAndGet()
                }
            }
        }
        (writers + readers).forEach(Thread::start)
        (writers + readers).forEach(Thread::join)

        missing.get() shouldBe 0
        ServiceLoader.load<SentinelService>().single().id() shouldBe "sentinel"
        fresh.count { ServiceLoader.load(it).count() == 1 } shouldBe fresh.size
    }
}
