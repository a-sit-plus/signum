@file:OptIn(SignumInternals::class)

package at.asitplus.signum

import at.asitplus.nonFatalOrThrow
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.WithSourceRepresentation
import at.asitplus.signum.indispensable.installIndispensable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.cancellation.CancellationException
import kotlin.reflect.KClass

/**
 * Registry of service provider instances by service interface.
 *
 * Every lookup asks the registered providers in order and returns the first result:
 * * A provider **declines** by returning `null` or throwing [UnsupportedCryptoException], wherever that exception
 *   comes from. The next provider is asked.
 * * A provider that throws [ProviderOperationFailed] ends the lookup with that very exception.
 * * Cancellation, fatal errors and JVM interruption propagate unchanged.
 * * Any other non-fatal exception ends the lookup with a [ProviderOperationFailed] built from safe labels only.
 * * If every provider declines, the lookup throws an [UnsupportedCryptoException].
 *
 * Exceptions thrown by a lookup never contain the lookup input, provider messages, causes or suppressed exceptions.
 * The only exception to this is [MalformedEncodingException], whose message and cause are kept on exhaustion.
 *
 * The registry only enforces "decline before acting" for streamed digest and MAC input. For key import, key
 * generation and any other side effect, it cannot detect a provider that declines too late, including through an
 * [UnsupportedCryptoException] escaping a nested lookup after key material was transferred. Preventing this is the
 * provider's responsibility.
 *
 * Providers registered later take precedence over earlier ones. Registering a provider first installs
 * _Indispensable_'s built-ins, so these never take precedence over it. Install other modules
 * (`Signum.installSupreme()`, …) before registering your own providers: a module installed later puts its providers
 * ahead of yours. Finish registration before the first lookup starts: registering during a lookup (including a
 * suspended one) is unsupported and not detected.
 */
object ServiceLoader {
    private val THE_MAP = mutableMapOf<KClass<out Any>, ArrayDeque<*>>()

    @Suppress("UNCHECKED_CAST")
    private fun <T : Any> getStorageFromMap(clazz: KClass<T>): ArrayDeque<T> =
        THE_MAP.getOrPut(clazz) { ArrayDeque<T>() } as ArrayDeque<T>

    // this is what sweetspi would do automatically; it's a bit of a pain right now
    /**
     * Registers [it] without installing _Indispensable_'s built-ins first. _Indispensable_ uses this for its own
     * built-ins, since installing them from inside their own installation would recurse.
     */
    @PublishedApi
    internal fun <T : Any> register(it: T, clazz: KClass<T>) {
        require(it::class != clazz) { "You should use register<ServiceInterface>(ServiceProviderInstantiation)" }
        getStorageFromMap(clazz).addFirst(it)
    }

    /**
     * Registers [it] as a provider of [T], ahead of all providers registered before. _Indispensable_'s built-ins are
     * installed first, so that they never take precedence over [it].
     * This needs the same exact class as [load] will use. You cannot register for intermediate interfaces!
     */
    inline fun <reified T : Any> register(it: T) {
        Signum.installIndispensable()
        register(it, T::class)
    }

    /** A safe label for [provider] in diagnostics: its simple class name. */
    @PublishedApi
    internal fun providerLabel(provider: Any): String = provider::class.simpleName ?: "<anonymous>"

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
        final override fun equals(other: Any?) =
            (other is UnknownShim) && (this::class == other::class) && (sourceRepresentation == other.sourceRepresentation)

        final override fun hashCode() = this::class.hashCode() * 31 + sourceRepresentation.hashCode()
        final override fun toString() =
            "${this::class.simpleName ?: "Unknown"}(unsupported ${sourceRepresentation.x?.let { it::class.simpleName } ?: "value"})"

        protected val fails: Nothing get() = throw lookupResult
    }

    /** The providers of one service interface, in lookup order. See [ServiceLoader] for the selection contract. */
    class ServiceProviders<out T : Any>(@PublishedApi internal val className: String, private val inner: Iterable<T>) :
        Iterable<T> by inner {

        /**
         * Returns the first result that a provider produces for [what]. See [ServiceLoader] for the contract.
         * @throws UnsupportedCryptoException if every provider declines
         * @throws ProviderOperationFailed if a provider fails after accepting the request
         */
        inline fun <reified KeyT, ResultT> get(what: KeyT, loadBlock: T.(KeyT) -> (ResultT?)): ResultT {
            if (what is UnknownShim) throw what.lookupResult
            val declines = mutableListOf<Pair<Any, UnsupportedCryptoException?>>()
            for (provider in this) {
                try {
                    val result = provider.loadBlock(what)
                    if (result != null) return result
                    declines += provider to null
                } catch (decline: UnsupportedCryptoException) {
                    declines += provider to decline
                } catch (failure: Throwable) {
                    throw providerFailed(provider, KeyT::class.simpleName, failure)
                }
            }
            throw noProviderFound(KeyT::class.simpleName, declines)
        }

        /**
         * Like [get], for lookups made from a coroutine. In addition, a `CancellationException` that escapes a provider
         * while the calling coroutine is still active is the provider's own (for example its own `withTimeout`), and
         * ends the lookup with a [ProviderOperationFailed]. If the caller was cancelled, the exception propagates
         * unchanged. A context without a `Job` always counts as active.
         * @throws UnsupportedCryptoException if every provider declines
         * @throws ProviderOperationFailed if a provider fails after accepting the request
         */
        suspend inline fun <reified KeyT, ResultT> getSuspending(what: KeyT, loadBlock: T.(KeyT) -> (ResultT?)): ResultT {
            val caller = currentCoroutineContext()
            return get<KeyT, ResultT>(what) {
                try {
                    loadBlock(it)
                } catch (cancellation: CancellationException) {
                    throw providerCancelled(caller, this, KeyT::class.simpleName, cancellation)
                }
            }
        }

        /**
         * Like [get], but turns exhaustion into an opaque value built by [unknownCtor] that retains [what].
         * Terminal failures, cancellation and fatal errors propagate.
         */
        @Suppress("BOUNDS_NOT_ALLOWED_IF_BOUNDED_BY_TYPE_PARAMETER")
        inline fun <reified KeyT : Any, ResultT, UnsupportedT> getWithUnknown(
            what: KeyT, unknownCtor: (KeyT, UnsupportedCryptoException) -> UnsupportedT, loadBlock: T.(KeyT) -> (ResultT?)
        ) where UnsupportedT : ResultT, UnsupportedT : UnknownShim = try {
            get(what, loadBlock)
        } catch (x: UnsupportedCryptoException) {
            unknownCtor(what, x)
        }

        /**
         * Classifies a non-decline [failure] that escaped [provider]: cancellation, fatal errors and interruption are
         * rethrown, an explicit [ProviderOperationFailed] is returned unchanged, and anything else is replaced by a
         * [ProviderOperationFailed] that names only the operation, the provider and the failure type.
         */
        @PublishedApi
        internal fun providerFailed(provider: Any, keyType: String?, failure: Throwable): ProviderOperationFailed {
            val nonFatal = failure.nonFatalOrThrow()
            return nonFatal as? ProviderOperationFailed
                ?: ProviderOperationFailed(lookupLabel(keyType), providerLabel(provider), nonFatal::class.simpleName)
        }

        /**
         * Classifies a [cancellation] that escaped [provider] during a suspending lookup: if the [caller] is still
         * active, the cancellation belongs to the provider (its own timeout, or a scope it cancelled) and becomes a
         * [ProviderOperationFailed]; otherwise the caller was cancelled and [cancellation] is rethrown unchanged.
         */
        @PublishedApi
        internal fun providerCancelled(
            caller: CoroutineContext, provider: Any, keyType: String?, cancellation: CancellationException
        ): ProviderOperationFailed =
            if (caller.isActive) ProviderOperationFailed(lookupLabel(keyType), providerLabel(provider), cancellation::class.simpleName)
            else throw cancellation

        /**
         * Builds the exhaustion exception: one line per declining provider with a hint at how it declined. Decline
         * messages are not included, since they may echo the input; only a [MalformedEncodingException]'s message is,
         * and it becomes the cause.
         */
        @PublishedApi
        internal fun noProviderFound(
            keyType: String?, declines: List<Pair<Any, UnsupportedCryptoException?>>
        ): UnsupportedCryptoException {
            if (declines.isEmpty()) return UnsupportedCryptoException("No $className is loaded. Did you forget init() somewhere?")
            val sb = StringBuilder("No loaded $className is able to handle the requested ${keyType ?: "value"}.")
            for ((provider, decline) in declines) {
                sb.append("\n- ").append(providerLabel(provider)).append(" reports: ")
                when (decline) {
                    null -> sb.append("<no explicit error; it likely did not recognize the ${keyType ?: "value"}>")
                    is MalformedEncodingException -> sb.append("malformed encoding: ").append(decline.message)
                    else -> sb.append("<it declined with ${decline::class.simpleName}>")
                }
            }
            val malformed = declines.firstNotNullOfOrNull { it.second as? MalformedEncodingException }
            return UnsupportedCryptoException(sb.toString(), malformed)
        }

        private fun lookupLabel(keyType: String?) =
            if (keyType == null) "$className lookup" else "$className lookup for a $keyType"
    }

    @PublishedApi
    internal fun <T : Any> load(clazz: KClass<T>): ServiceProviders<T> =
        ServiceProviders(clazz.simpleName ?: "<anonymous>", getStorageFromMap(clazz))

    @Suppress("UNCHECKED_CAST")
    inline fun <reified T : Any> load(): ServiceProviders<T> = load(T::class)
}
