@file:OptIn(SignumInternals::class)

package at.asitplus.signum

import at.asitplus.nonFatalOrThrow
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.WithSourceRepresentation
import kotlin.reflect.KClass

/**
 * Registry of service provider instances by service interface. Providers registered later take precedence.
 * Install modules before registering overrides, and finish registration before starting lookups.
 *
 * A null result or a non-fatal exception lets the next provider try. Providers are responsible for redacting
 * confidential diagnostics, undoing side effects before declining, and handling their own internal cancellation.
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
        protected val fails: Nothing get() = throw UnsupportedCryptoException("Cannot use $this")
    }

    /** The providers of one service interface, in lookup order. See [ServiceLoader] for the selection contract. */
    class ServiceProviders<out T: Any>(@PublishedApi internal val className: String, private val inner: Iterable<T>): Iterable<T> by inner {
        /**
         * Returns the first non-null result. Null and non-fatal exceptions decline the request.
         * Cancellation propagates unchanged, as do interruption and fatal JVM/Android errors.
         * Providers must handle their own internal cancellations, clean up side effects before declining, and
         * keep confidential data out of exceptions, including their causes and suppressed exceptions.
         *
         * @throws UnsupportedCryptoException if every provider declines, with their failures suppressed in lookup order
         */
        inline fun <reified KeyT, ResultT> get(what: KeyT, loadBlock: T.(KeyT) -> ResultT?): ResultT =
            get(what, onDecline = {}, loadBlock)

        @PublishedApi
        internal inline fun <reified KeyT, ResultT> get(
            what: KeyT,
            onDecline: (Throwable?) -> Unit,
            loadBlock: T.(KeyT) -> ResultT?,
        ): ResultT {
            if (what is UnknownShim) throw what.lookupResult
            if (none()) throw UnsupportedCryptoException("No $className is loaded. Did you forget init() somewhere?")
            val failures = mutableListOf<Pair<String, Throwable?>>()
            for (provider in this) {
                val failure = try {
                    provider.loadBlock(what)?.let { return it }
                    null
                } catch (e: Throwable) {
                    e.nonFatalOrThrow()
                }
                onDecline(failure)
                failures.add((provider::class.simpleName ?: "<anonymous>") to failure)
            }
            throw exhausted(KeyT::class.simpleName ?: "value", failures)
        }

        @PublishedApi
        internal fun exhausted(requestType: String, failures: List<Pair<String, Throwable?>>): UnsupportedCryptoException {
            val message = buildString {
                append("No loaded $className supports the requested $requestType.")
                for ((provider, failure) in failures) {
                    append("\n- $provider reports: ")
                    if (failure == null) append("<no explicit error>")
                    else {
                        append(failure::class.simpleName ?: "Throwable")
                        failure.message?.takeIf { it.isNotEmpty() }?.let {
                            append(": ").append(it.lineSequence().joinToString(" "))
                        }
                    }
                }
            }
            return UnsupportedCryptoException(message).also { exhausted ->
                for ((_, failure) in failures) {
                    failure?.let(exhausted::addSuppressed)
                }
            }
        }

        /**
         * Like [get], but turns exhaustion into an opaque value built by [unknownCtor] that retains [what].
         * The opaque value retains the complete lookup diagnostic. Cancellation and fatal errors propagate.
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
