package at.asitplus.signum

/**
 * Values of a type that are currently known: built-ins plus whatever registered providers contribute.
 * A snapshot, not exhaustive. It may grow when providers are registered. Duplicates are removed by equality.
 */
interface Enumeration<out T> {
    val entries: Set<T>
}

/** Collects the values contributed by all registered providers of type [P], in [ServiceLoader] order (overrides first). */
internal inline fun <reified P : Any, T> providerEntries(select: P.() -> Iterable<T>): Set<T> =
    ServiceLoader.load<P>().flatMapTo(LinkedHashSet()) { it.select() }
