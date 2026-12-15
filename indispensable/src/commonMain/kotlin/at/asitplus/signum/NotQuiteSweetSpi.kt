@file:OptIn(SignumInternals::class)

package at.asitplus.signum

import at.asitplus.nonFatalOrThrow
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.WithSourceRepresentation
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.reflect.KClass

/**
 * Registry of service provider instances by service interface. Providers registered later take precedence over earlier
 * ones.
 *
 * The registry is copy-on-write: a registration publishes a new, immutable map, and a lookup reads whichever map is
 * current, without locking and without writing. So lookups and registrations on any number of threads never corrupt
 * the registry, and a lookup sees each registration either completely or not at all.
 */
@OptIn(ExperimentalAtomicApi::class)
object ServiceLoader {
    /** The providers of each service interface, newest first. */
    private val registry = AtomicReference<Map<KClass<out Any>, List<Any>>>(emptyMap())

    // this is what sweetspi would do automatically; it's a bit of a pain right now
    @PublishedApi internal fun <T: Any> register(it: T, clazz: KClass<T>) {
        require(it::class != clazz) { "You should use register<ServiceInterface>(ServiceProviderInstantiation)"}
        while (true) {
            val current = registry.load()
            val updated = current + (clazz to (listOf<Any>(it) + current[clazz].orEmpty()))
            if (registry.compareAndSet(current, updated)) return
        }
    }
    /** This needs the same exact class as [get] will use. You cannot register for intermediate interfaces! */
    inline fun <reified T: Any> register(it: T) { register(it, T::class) }

    /**
     * Base for a module's own opaque values, retaining the complete input and the failed lookup.
     *
     * [lookupResult] is built on first access, not when the value is decoded: a document can carry many unknown
     * elements, and each failure would otherwise retain every provider's exception for as long as the value lives.
     */
    @SignumInternals
    abstract class UnknownShim protected constructor(
        source: Any,
        lookup: () -> UnsupportedCryptoException,
    ) : WithSourceRepresentation {
        /** Creates the shim with an already built [lookupResult]. */
        protected constructor(source: Any, lookupResult: UnsupportedCryptoException) : this(source, { lookupResult })

        /** Why no provider could interpret this value. */
        val lookupResult: UnsupportedCryptoException by lazy(lookup)

        final override val sourceRepresentation = SourceRepresentationStorage().also { it.x = source }
        final override fun equals(other: Any?) = (other is UnknownShim) && (this::class == other::class) && (sourceRepresentation == other.sourceRepresentation)
        final override fun hashCode() = this::class.hashCode() * 31 + sourceRepresentation.hashCode()
        final override fun toString() = "Failed to parse ($sourceRepresentation)"
        protected val fails: Nothing get() = throw lookupResult
    }

    class ServiceProviders<out T: Any>(@PublishedApi internal val className: String, private val inner: Iterable<T>): Iterable<T> by inner {
        /** Returns the first provider result or throws [UnsupportedCryptoException] with the collected failures. */
        inline fun <reified KeyT, ResultT> get(what: KeyT, loadBlock: T.(KeyT)->(ResultT?)): ResultT {
            if (what is UnknownShim) throw what.lookupResult
            val failures = mutableListOf<Pair<String, Throwable?>>()
            if (none()) throw UnsupportedCryptoException("No $className is loaded. Did you forget init() somewhere?")
            for (provider in this) {
                try {
                    val result = provider.loadBlock(what)
                    if (result != null) return result
                    failures.add(Pair(provider::class.simpleName ?: "<anonymous>", null))
                } catch (e: Throwable) {
                    failures.add(Pair(provider::class.simpleName ?: "<anonymous>", e.nonFatalOrThrow()))
                }
            }
            val sb = StringBuilder("No loaded $className supports the requested ${KeyT::class.simpleName ?: "value"}.")
            for ((provider, failure) in failures) {
                sb.append('\n')
                sb.append("- $provider reports: ")
                if (failure == null) sb.append("<no explicit error>")
                else {
                    sb.append(failure::class.simpleName ?: "Throwable")
                    failure.message?.takeIf { it.isNotEmpty() }?.let {
                        sb.append(": ").append(it.lineSequence().joinToString(" "))
                    }
                }
            }
            val x = UnsupportedCryptoException(sb.toString())
            for ((_, failure) in failures) {
                failure?.let(x::addSuppressed)
            }
            throw x
        }

        @Suppress("BOUNDS_NOT_ALLOWED_IF_BOUNDED_BY_TYPE_PARAMETER")
        inline fun <reified KeyT: Any, ResultT, UnsupportedT> getWithUnknown(
            what: KeyT,
            unknownCtor: (KeyT, () -> UnsupportedCryptoException)->UnsupportedT,
            crossinline loadBlock: T.(KeyT)->(ResultT?)
        ): ResultT where UnsupportedT : ResultT, UnsupportedT : UnknownShim {
            if (what is UnknownShim) throw what.lookupResult
            for (provider in this) {
                val result = try { provider.loadBlock(what) } catch (e: Throwable) { val _ = e.nonFatalOrThrow(); null }
                if (result != null) return result
            }
            // The diagnostic repeats the lookup, only if someone asks for it.
            return unknownCtor(what) {
                try {
                    get(what) { loadBlock(it) }
                    UnsupportedCryptoException("A provider registered after decoding supports this value; decode it again")
                } catch (x: UnsupportedCryptoException) {
                    x
                }
            }
        }
    }
    /** The providers of [clazz] registered at the time of the call: later registrations do not show up in the result. */
    @Suppress("UNCHECKED_CAST")
    @PublishedApi internal fun <T: Any> load(clazz: KClass<T>): ServiceProviders<T> =
        ServiceProviders(clazz.simpleName ?: "<anonymous>", registry.load()[clazz].orEmpty() as List<T>)
    /** The providers of [T] registered at the time of the call, newest first. Hold no result across registrations. */
    inline fun <reified T: Any> load(): ServiceProviders<T> = load(T::class)
}
