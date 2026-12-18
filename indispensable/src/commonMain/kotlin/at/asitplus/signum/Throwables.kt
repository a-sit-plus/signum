package at.asitplus.signum

/** A cryptographic operation failed. */
open class CryptoOperationFailed(message: String) : RuntimeException(message)

/**
 * The requested algorithm, key or configuration is unsupported. Like other non-fatal provider failures, this
 * exception declines the request. When every provider declines, [ServiceLoader] throws one exception with the
 * service and request type names and each provider's diagnostic. The original failures are suppressed on it
 * in lookup order. Providers are responsible for keeping confidential data out of these diagnostics and
 * cleaning up side effects before declining.
 *
 * On the JVM with assertions enabled, as in tests, kotlinx.coroutines may hand you a copy of an exception that crossed
 * a coroutine boundary. Its [cause] is then the original, which holds the suppressed failures.
 */
open class UnsupportedCryptoException(message: String? = null, cause: Throwable? = null) :
    UnsupportedOperationException(message, cause)

/**
 * Runs [block] and gives what it throws one type at a decoding boundary.
 *
 * * Fatal errors and cancellation propagate unchanged.
 * * An [E] passes unchanged, and so does an [UnsupportedCryptoException]: it says "nobody supports this", not "this
 *   is malformed".
 * * Everything else is rethrown as [wrap] makes it, which should keep the original as its cause.
 */
@SignumInternals
inline fun <reified E : Throwable, R> rethrowingAs(wrap: (Throwable) -> E, block: () -> R): R =
    at.asitplus.catchingUnwrapped(block).getOrElse {
        throw if (it is E || it is UnsupportedCryptoException) it else wrap(it)
    }
