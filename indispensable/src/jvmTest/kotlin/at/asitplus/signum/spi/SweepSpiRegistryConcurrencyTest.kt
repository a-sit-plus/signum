// Target: module `indispensable`, source set `jvmTest`
// Path:   indispensable/src/jvmTest/kotlin/at/asitplus/signum/spi/SweepSpiRegistryConcurrencyTest.kt
//
// WARNING: on the current code the second test corrupts the process-wide ServiceLoader map. Other suites running in
// the same test JVM afterwards may lose their providers. Run it alone, e.g.
//   ./gradlew :indispensable:jvmTest --tests 'at.asitplus.signum.spi.SweepSpiRegistryConcurrencyTest*'

package at.asitplus.signum.spi

import at.asitplus.signum.ServiceLoader
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import java.util.concurrent.atomic.AtomicInteger
import kotlin.reflect.KClass

/** Scoped to this file: no other suite registers or looks up these service types. */
private interface SweepSentinelService { fun id(): String }
private object SweepSentinel : SweepSentinelService { override fun id() = "sweep-sentinel" }
private interface SweepNeverRegisteredService

/** The registry's backing map, read through reflection (it is private to [ServiceLoader]). */
private fun registryKeys(): Set<Any?> =
    (ServiceLoader::class.java.getDeclaredField("THE_MAP").apply { isAccessible = true }.get(null) as Map<*, *>)
        .keys.toSet()

/** Distinct classes nobody registers providers for: array classes of increasing dimension over [bases]. */
private fun freshServiceTypes(bases: List<Class<*>>, depth: Int): List<KClass<*>> = buildList {
    for (base in bases) {
        var c: Class<*> = base
        repeat(depth) {
            c = java.lang.reflect.Array.newInstance(c, 0).javaClass
            add(c.kotlin)
        }
    }
}

@Suppress("UNCHECKED_CAST")
private fun lookUp(type: KClass<*>) = ServiceLoader.load(type as KClass<Any>)

val SweepSpiRegistryConcurrencyTest by matrixSuite {

    "looking up a service type without providers leaves the registry unchanged" {
        val providers = ServiceLoader.load<SweepNeverRegisteredService>()
        providers.none() shouldBe true
        // A lookup is a read. Writing here is what lets concurrent first lookups corrupt the registry.
        registryKeys().contains(SweepNeverRegisteredService::class) shouldBe false
    }

    "concurrent first lookups of other service types never lose a registered provider" {
        ServiceLoader.register<SweepSentinelService>(SweepSentinel)
        val missing = AtomicInteger()
        val baseSets = listOf(
            listOf(String::class.java, Long::class.javaObjectType, Thread::class.java, Any::class.java),
            listOf(Double::class.javaObjectType, Char::class.javaObjectType, Byte::class.javaObjectType, Short::class.javaObjectType),
            listOf(Float::class.javaObjectType, Boolean::class.javaObjectType, Number::class.java, CharSequence::class.java),
        )
        for (bases in baseSets) {
            val fresh = freshServiceTypes(bases, depth = 250)
            val writers = fresh.chunked(fresh.size / 8).map { chunk ->
                Thread {
                    for (type in chunk) {
                        val _ = lookUp(type)
                        if (ServiceLoader.load<SweepSentinelService>().none()) missing.incrementAndGet()
                    }
                }
            }
            val readers = List(4) {
                Thread {
                    repeat(20_000) {
                        if (ServiceLoader.load<SweepSentinelService>().none()) missing.incrementAndGet()
                    }
                }
            }
            (writers + readers).forEach(Thread::start)
            (writers + readers).forEach(Thread::join)
        }
        missing.get() shouldBe 0
        ServiceLoader.load<SweepSentinelService>().single().id() shouldBe "sweep-sentinel"
    }
}
