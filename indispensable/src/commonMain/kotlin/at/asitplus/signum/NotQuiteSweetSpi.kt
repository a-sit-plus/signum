@file:OptIn(SignumInternals::class)

package at.asitplus.signum

import at.asitplus.nonFatalOrThrow
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.WithSourceRepresentation
import at.asitplus.signum.indispensable.installIndispensable
import kotlinx.coroutines.isActive
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlin.reflect.KClass

/**
 * Registry of service provider instances by service interface. Providers registered later take precedence over
 * earlier ones. Finish registration before the first lookup; registration is not synchronized.
 *
 * A lookup asks the providers in order and returns the first result:
 * * `null` or an [UnsupportedCryptoException] is a decline: the next provider is asked.
 * * [ProviderOperationFailed] ends the lookup unchanged. Any other non-fatal exception ends it with a
 *   [ProviderOperationFailed] that only names the lookup, the provider and the exception type.
 * * Cancellation and fatal errors propagate.
 * * If every provider declines, the lookup throws an [UnsupportedCryptoException].
 */
object ServiceLoader {
    private val THE_MAP = mutableMapOf<KClass<out Any>, ArrayDeque<*>>()

    @Suppress("UNCHECKED_CAST")
    private fun <T : Any> getStorageFromMap(clazz: KClass<T>): ArrayDeque<T> =
        THE_MAP.getOrPut(clazz) { ArrayDeque<T>() } as ArrayDeque<T>

    // this is what sweetspi would do automatically; it's a bit of a pain right now
    /** Registers without installing _Indispensable_ first; for _Indispensable_'s own built-ins. */
    @PublishedApi
    internal fun <T : Any> register(it: T, clazz: KClass<T>) {
        require(it::class != clazz) { "You should use register<ServiceInterface>(ServiceProviderInstantiation)" }
        getStorageFromMap(clazz).addFirst(it)
    }

    /**
     * Registers [it] ahead of all providers registered before. _Indispensable_'s built-ins are installed first, so
     * they never take precedence over [it]. Install other modules (`Signum.installSupreme()`, …) before registering
     * your own providers.
     *
     * This needs the same exact class as [load] will use. You cannot register for intermediate interfaces!
     */
    inline fun <reified T : Any> register(it: T) {
        Signum.installIndispensable()
        register(it, T::class)
    }

    /** Base for a module's own opaque values, retaining the complete input and the failed lookup. */
    @SignumInternals
    abstract class UnknownShim protected constructor(
        source: Any,
        val lookupResult: UnsupportedCryptoException
    ) : WithSourceRepresentation {
        final override val sourceRepresentation = SourceRepresentationStorage().also { it.x = source }
        final override fun equals(other: Any?) =
            (other is UnknownShim) && (this::class == other::class) && (sourceRepresentation == other.sourceRepresentation)

        final override fun hashCode() = this::class.hashCode() * 31 + sourceRepresentation.hashCode()

        /** Only type names: the retained input may be confidential. */
        final override fun toString() =
            "${this::class.simpleName}(unsupported ${sourceRepresentation.x?.let { it::class.simpleName }})"

        protected val fails: Nothing get() = throw lookupResult
    }

    /** A safe label for [provider] in diagnostics: its simple class name. */
    @PublishedApi
    internal fun providerLabel(provider: Any) = provider::class.simpleName ?: "<anonymous>"

    class ServiceProviders<out T : Any>(@PublishedApi internal val className: String, private val inner: Iterable<T>) :
        Iterable<T> by inner {

        /**
         * Returns the first result a provider produces for [what]. See [ServiceLoader] for how providers are asked.
         * @throws UnsupportedCryptoException if every provider declines
         * @throws ProviderOperationFailed if a provider fails
         */
        inline fun <reified KeyT, ResultT> get(what: KeyT, loadBlock: T.(KeyT) -> (ResultT?)): ResultT {
            if (what is UnknownShim) throw what.lookupResult
            val declines = mutableListOf<Pair<Any, UnsupportedCryptoException?>>()
            for (provider in this) {
                try {
                    val result = provider.loadBlock(what)
                    if (result != null) return result
                    declines += provider to null
                } catch (e: UnsupportedCryptoException) {
                    declines += provider to e
                } catch (e: Throwable) {
                    throw providerFailed(provider, KeyT::class.simpleName, e)
                }
            }
            throw noProviderFound(KeyT::class.simpleName, declines)
        }

        /**
         * Like [get], for coroutines. A `CancellationException` escaping a provider while the caller is still active
         * belongs to the provider (for example its own `withTimeout`) and fails the lookup with
         * [ProviderOperationFailed]. If the caller was cancelled, it propagates.
         */
        suspend inline fun <reified KeyT, ResultT> getSuspending(what: KeyT, loadBlock: T.(KeyT) -> (ResultT?)): ResultT {
            val caller = currentCoroutineContext()
            return get<KeyT, ResultT>(what) {
                try {
                    loadBlock(it)
                } catch (e: CancellationException) {
                    throw providerCancelled(caller, this, KeyT::class.simpleName, e)
                }
            }
        }

        /** Like [get], but turns "every provider declined" into an opaque value built by [unknownCtor]. */
        @Suppress("BOUNDS_NOT_ALLOWED_IF_BOUNDED_BY_TYPE_PARAMETER")
        inline fun <reified KeyT : Any, ResultT, UnsupportedT> getWithUnknown(
            what: KeyT, unknownCtor: (KeyT, UnsupportedCryptoException) -> UnsupportedT, loadBlock: T.(KeyT) -> (ResultT?)
        ) where UnsupportedT : ResultT, UnsupportedT : UnknownShim = try {
            get(what, loadBlock)
        } catch (x: UnsupportedCryptoException) {
            unknownCtor(what, x)
        }

        /** Rethrows fatal errors and cancellation; never keeps the original message or cause, which may hold secrets. */
        @PublishedApi
        internal fun providerFailed(provider: Any, keyType: String?, failure: Throwable): ProviderOperationFailed {
            val nonFatal = failure.nonFatalOrThrow()
            return nonFatal as? ProviderOperationFailed
                ?: ProviderOperationFailed(lookupLabel(keyType), providerLabel(provider), nonFatal::class.simpleName)
        }

        @PublishedApi
        internal fun providerCancelled(caller: CoroutineContext, provider: Any, keyType: String?, e: CancellationException) =
            if (caller.isActive) ProviderOperationFailed(lookupLabel(keyType), providerLabel(provider), e::class.simpleName)
            else throw e

        /** Only names the declining providers; the cause is kept only for malformed public data. */
        @PublishedApi
        internal fun noProviderFound(keyType: String?, declines: List<Pair<Any, UnsupportedCryptoException?>>): UnsupportedCryptoException {
            if (declines.isEmpty()) return UnsupportedCryptoException("No $className is loaded. Did you forget init() somewhere?")
            val message = "No loaded $className can handle the requested ${keyType ?: "value"}. " +
                    "Declined by: ${declines.joinToString { providerLabel(it.first) }}"
            val malformed = declines.firstNotNullOfOrNull { it.second as? MalformedEncodingException }
                ?: return UnsupportedCryptoException(message)
            return UnsupportedCryptoException("$message. Malformed encoding: ${malformed.message}", malformed)
        }

        private fun lookupLabel(keyType: String?) = if (keyType == null) "$className lookup" else "$className lookup for a $keyType"
    }

    @PublishedApi
    internal fun <T : Any> load(clazz: KClass<T>): ServiceProviders<T> =
        ServiceProviders(clazz.simpleName ?: "<anonymous>", getStorageFromMap(clazz))

    @Suppress("UNCHECKED_CAST")
    inline fun <reified T : Any> load(): ServiceProviders<T> = load(T::class)
}
