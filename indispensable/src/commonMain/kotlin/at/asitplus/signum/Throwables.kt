package at.asitplus.signum

import kotlinx.coroutines.CopyableThrowable
import kotlinx.coroutines.ExperimentalCoroutinesApi

/** A cryptographic operation failed. */
open class CryptoOperationFailed(message: String) : RuntimeException(message)

/**
 * The requested algorithm, key or configuration is unsupported. Like other non-fatal provider failures, this
 * exception declines the request. When every provider declines, [ServiceLoader] throws one exception with the
 * service and request type names and each provider's diagnostic. The original failures are suppressed on it
 * in lookup order. Providers are responsible for keeping confidential data out of these diagnostics and
 * cleaning up side effects before declining.
 */
@OptIn(ExperimentalCoroutinesApi::class)
open class UnsupportedCryptoException(message: String? = null, cause: Throwable? = null) :
    UnsupportedOperationException(message, cause), CopyableThrowable<UnsupportedCryptoException> {
    /**
     * Opts out of coroutine stack-trace recovery: a recovered copy would lose the suppressed provider failures, so
     * callers always receive the original exception.
     */
    override fun createCopy(): UnsupportedCryptoException? = null
}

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
