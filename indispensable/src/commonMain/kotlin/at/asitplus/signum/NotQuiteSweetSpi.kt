@file:OptIn(SignumInternals::class)

package at.asitplus.signum

import at.asitplus.nonFatalOrThrow
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.WithSourceRepresentation
import at.asitplus.signum.indispensable.installIndispensable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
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
 *
 * The registry only enforces "decline before acting" for streamed digest and MAC input. For key import, key
 * generation and any other side effect, it cannot detect a provider that declines too late, including through an
 * [UnsupportedCryptoException] escaping a nested lookup after key material was transferred. Preventing this is the
 * provider's responsibility.
 *
 * Providers registered later take precedence over earlier ones. Registering a provider first installs
 * _Indispensable_'s built-ins, and Signum's built-in providers always rank behind every provider registered with
 * [register], even if a module installs them later. Finish registration before the first lookup starts: registering
 * during a lookup (including a suspended one) is unsupported and not detected.
 */
object ServiceLoader {
    /** The providers of one service interface: overrides first, then built-ins; most recent first within each tier. */
    private class Registrations<T : Any> : Iterable<T> {
        val overrides = ArrayDeque<T>()
        val builtIns = ArrayDeque<T>()
        override fun iterator(): Iterator<T> = object : Iterator<T> {
            private var current = overrides.iterator()
            private var inBuiltIns = false
            override fun hasNext(): Boolean {
                if (current.hasNext()) return true
                if (inBuiltIns) return false
                inBuiltIns = true
                current = builtIns.iterator()
                return current.hasNext()
            }

            override fun next(): T {
                if (!hasNext()) throw NoSuchElementException()
                return current.next()
            }
        }
    }

    private val THE_MAP = mutableMapOf<KClass<out Any>, Registrations<*>>()

    @Suppress("UNCHECKED_CAST")
    private fun <T : Any> getStorageFromMap(clazz: KClass<T>): Registrations<T> =
        THE_MAP.getOrPut(clazz) { Registrations<T>() } as Registrations<T>

    // this is what sweetspi would do automatically; it's a bit of a pain right now
    @PublishedApi
    internal fun <T : Any> register(it: T, clazz: KClass<T>) {
        require(it::class != clazz) { "You should use register<ServiceInterface>(ServiceProviderInstantiation)" }
        Signum.installIndispensable() // built-ins first, so that this override is never installed behind them
        getStorageFromMap(clazz).overrides.addFirst(it)
    }

    @PublishedApi
    internal fun <T : Any> registerBuiltIn(it: T, clazz: KClass<T>) {
        require(it::class != clazz) { "You should use registerBuiltIn<ServiceInterface>(ServiceProviderInstantiation)" }
        getStorageFromMap(clazz).builtIns.addFirst(it)
    }

    /**
     * Registers [it] as a provider of [T], ahead of all providers registered before and of all built-ins.
     * This needs the same exact class as [load] will use. You cannot register for intermediate interfaces!
     */
    inline fun <reified T : Any> register(it: T) {
        register(it, T::class)
    }

    /**
     * Registers one of Signum's built-in providers. Built-ins always rank behind every provider registered with
     * [register], even if installation happens later; among built-ins, later registration is tried first.
     */
    @SignumInternals
    inline fun <reified T : Any> registerBuiltIn(it: T) {
        registerBuiltIn(it, T::class)
    }

    /** A safe label for [provider] in diagnostics: its simple class name. */
    @PublishedApi
    internal fun providerLabel(provider: Any): String = provider::class.simpleName ?: "<anonymous>"

    /**
     * Classifies a non-decline [failure] that escaped [provider]: cancellation, fatal errors and interruption are
     * rethrown, an explicit [ProviderOperationFailed] is returned unchanged, and anything else is replaced by a
     * [ProviderOperationFailed] that names only the operation, the provider and the failure type.
     */
    @PublishedApi
    internal fun terminalFailure(className: String, keyType: String?, provider: Any, failure: Throwable): ProviderOperationFailed {
        val nonFatal = failure.nonFatalOrThrow()
        if (nonFatal is ProviderOperationFailed) return nonFatal
        return ProviderOperationFailed(
            operation = operationLabel(className, keyType),
            provider = providerLabel(provider),
            failureType = nonFatal::class.simpleName,
        )
    }

    /**
     * Classifies a [CancellationException] that escaped [provider] during a suspending lookup: if the caller is still
     * active, the cancellation belongs to the provider (its own timeout, or a scope it cancelled) and becomes a
     * [ProviderOperationFailed]; otherwise the caller was cancelled and [cancellation] is rethrown unchanged.
     */
    @PublishedApi
    internal suspend fun providerCancellation(
        className: String, keyType: String?, provider: Any, cancellation: CancellationException
    ): ProviderOperationFailed {
        if (!currentCoroutineContext().isActive) throw cancellation
        return ProviderOperationFailed(
            operation = operationLabel(className, keyType),
            provider = providerLabel(provider),
            failureType = cancellation::class.simpleName,
        )
    }

    @PublishedApi
    internal fun operationLabel(className: String, keyType: String?) =
        if (keyType == null) "$className lookup" else "$className lookup for a $keyType"

    /** Bookkeeping of one lookup's declines, shared by [ServiceProviders.get] and [ServiceProviders.getSuspending]. */
    @PublishedApi
    internal class Declines(private val className: String, private val keyType: String?) {
        private val providers = mutableListOf<String>()
        private var malformed: MalformedEncodingException? = null

        fun record(provider: Any, decline: UnsupportedCryptoException?) {
            providers += providerLabel(provider)
            if (decline is MalformedEncodingException && malformed == null) malformed = decline
        }

        fun exhausted(): UnsupportedCryptoException {
            if (providers.isEmpty()) return UnsupportedCryptoException("No $className is loaded. Did you forget init() somewhere?")
            val base = "No loaded $className can handle the requested ${keyType ?: "value"}. Declined by: ${providers.joinToString()}"
            val malformed = malformed ?: return UnsupportedCryptoException(base)
            return UnsupportedCryptoException("$base. Malformed encoding: ${malformed.message}", malformed)
        }
    }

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
            val declines = Declines(className, KeyT::class.simpleName)
            for (provider in this) {
                val result = try {
                    provider.loadBlock(what)
                } catch (decline: UnsupportedCryptoException) {
                    declines.record(provider, decline)
                    continue
                } catch (failure: Throwable) {
                    throw terminalFailure(className, KeyT::class.simpleName, provider, failure)
                }
                if (result != null) return result
                declines.record(provider, null)
            }
            throw declines.exhausted()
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
            if (what is UnknownShim) throw what.lookupResult
            val declines = Declines(className, KeyT::class.simpleName)
            for (provider in this) {
                val result = try {
                    provider.loadBlock(what)
                } catch (decline: UnsupportedCryptoException) {
                    declines.record(provider, decline)
                    continue
                } catch (cancellation: CancellationException) {
                    throw providerCancellation(className, KeyT::class.simpleName, provider, cancellation)
                } catch (failure: Throwable) {
                    throw terminalFailure(className, KeyT::class.simpleName, provider, failure)
                }
                if (result != null) return result
                declines.record(provider, null)
            }
            throw declines.exhausted()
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
    }

    @PublishedApi
    internal fun <T : Any> load(clazz: KClass<T>): ServiceProviders<T> =
        ServiceProviders(clazz.simpleName ?: "<anonymous>", getStorageFromMap(clazz))

    @Suppress("UNCHECKED_CAST")
    inline fun <reified T : Any> load(): ServiceProviders<T> = load(T::class)
}
