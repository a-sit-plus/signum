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
