package at.asitplus.signum

import at.asitplus.nonFatalOrThrow

/**
 * Values of a type that are currently known: built-ins plus whatever registered providers contribute.
 * A snapshot, not exhaustive. It may grow when providers are registered. Duplicates are removed by equality.
 */
interface Enumeration<out T> {
    val entries: Set<T>
}

/**
 * Collects the values contributed by all registered providers of type [P], in [ServiceLoader] order (overrides first).
 * Best effort: a provider failing non-fatally while contributing is skipped, so that one broken (e.g. optional,
 * unavailable) provider does not hide the values of all others. An explicit [ProviderOperationFailed], cancellation and
 * fatal errors propagate.
 */
internal inline fun <reified P : Any, T> providerEntries(select: P.() -> Iterable<T>): Set<T> =
    ServiceLoader.load<P>().flatMapTo(LinkedHashSet()) { provider ->
        try {
            provider.select().toList()
        } catch (failure: Throwable) {
            val nonFatal = failure.nonFatalOrThrow()
            if (nonFatal is ProviderOperationFailed) throw nonFatal
            emptyList()
        }
    }
