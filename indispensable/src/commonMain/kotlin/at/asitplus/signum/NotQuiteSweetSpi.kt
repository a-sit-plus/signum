@file:OptIn(SignumInternals::class)

package at.asitplus.signum

import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.WithSourceRepresentation
import kotlin.reflect.KClass

/**
 * Registry of service provider instances by service interface. Providers registered later take precedence.
 * Install modules before registering overrides, and finish registration before starting lookups.
 */
object ServiceLoader {
    private val THE_MAP = mutableMapOf<KClass<out Any>, ArrayDeque<*>>()
    @Suppress("UNCHECKED_CAST")
    private fun <T: Any> getStorageFromMap(clazz: KClass<T>): ArrayDeque<T> =
        THE_MAP.getOrPut(clazz) { ArrayDeque<T>() } as ArrayDeque<T>

    @PublishedApi internal fun <T: Any> register(it: T, clazz: KClass<T>) {
        require(it::class != clazz) { "You should use register<ServiceInterface>(ServiceProviderInstantiation)"}
        getStorageFromMap(clazz).addFirst(it)
    }

    /** Registers [it] for the exact service interface used by [load]. */
    inline fun <reified T: Any> register(it: T) { register(it, T::class) }

    /**
     * Base for a module's own opaque values, retaining the complete input and the failed lookup.
     * The input is kept for byte-exact re-encoding; [toString] only renders safe metadata.
     */
    @SignumInternals
    abstract class UnknownShim protected constructor(
        source: Any,
        val lookupResult: UnsupportedCryptoException
    ) : WithSourceRepresentation {
        final override val sourceRepresentation = SourceRepresentationStorage().also { it.x = source }
        final override fun equals(other: Any?) = (other is UnknownShim) && (this::class == other::class) && (sourceRepresentation == other.sourceRepresentation)
        final override fun hashCode() = this::class.hashCode() * 31 + sourceRepresentation.hashCode()
        final override fun toString() = "${this::class.simpleName ?: "Unknown"}(unsupported ${sourceRepresentation.x?.let { it::class.simpleName } ?: "value"})"
        protected val fails : Nothing get() = throw lookupResult
    }

    /** The providers of one service interface, in lookup order. See [ServiceLoader] for the selection contract. */
    class ServiceProviders<out T: Any>(@PublishedApi internal val className: String, private val inner: Iterable<T>): Iterable<T> by inner {
        /**
         * Returns the first non-null result. Returning null or throwing [UnsupportedCryptoException] declines
         * the request, including when a nested lookup declines. Every other exception propagates unchanged.
         * Providers may decline only while it is safe for another provider to handle the same request.
         *
         * @throws UnsupportedCryptoException if every provider declines
         */
        inline fun <reified KeyT, ResultT> get(what: KeyT, loadBlock: T.(KeyT)->(ResultT?)): ResultT {
            if (what is UnknownShim) throw what.lookupResult
            for (provider in this) {
                try {
                    provider.loadBlock(what)?.let { return it }
                } catch (_: UnsupportedCryptoException) {
                    // Try the next provider.
                }
            }
            throw UnsupportedCryptoException("No loaded $className supports the requested ${KeyT::class.simpleName ?: "value"}.")
        }

        /**
         * Like [get], but turns exhaustion into an opaque value built by [unknownCtor] that retains [what].
         * Terminal failures, cancellation and fatal errors propagate.
         */
        @Suppress("BOUNDS_NOT_ALLOWED_IF_BOUNDED_BY_TYPE_PARAMETER")
        inline fun <reified KeyT: Any, ResultT, UnsupportedT> getWithUnknown(
            what: KeyT, unknownCtor: (KeyT, UnsupportedCryptoException)->UnsupportedT, loadBlock: T.(KeyT)->(ResultT?)
        ) where UnsupportedT : ResultT, UnsupportedT : UnknownShim = try {
            get(what, loadBlock)
        } catch (x: UnsupportedCryptoException) {
            unknownCtor(what, x)
        }

    }
    @PublishedApi internal fun <T: Any> load(clazz: KClass<T>): ServiceProviders<T> =
        ServiceProviders(clazz.simpleName ?: "<anonymous>", getStorageFromMap(clazz))
    @Suppress("UNCHECKED_CAST")
    inline fun <reified T: Any> load(): ServiceProviders<T> = load(T::class)
}
