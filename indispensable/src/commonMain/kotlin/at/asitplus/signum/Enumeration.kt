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
 * A provider failing non-fatally while contributing is skipped, so that one broken (e.g. optional, unavailable)
 * provider does not hide the values of all others.
 *
 * Public only so that provider-aware enumerations in other Signum modules (e.g. JOSE and COSE signature algorithms)
 * share this behaviour.
 */
@SignumInternals
inline fun <reified P : Any, T> providerEntries(select: P.() -> Iterable<T>): Set<T> =
    ServiceLoader.load<P>().flatMapTo(LinkedHashSet()) { provider ->
        try {
            provider.select().toList()
        } catch (failure: Throwable) {
            val _ = failure.nonFatalOrThrow()
            emptyList()
        }
    }
