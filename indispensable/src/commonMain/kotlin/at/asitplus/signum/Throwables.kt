package at.asitplus.signum

import kotlin.coroutines.cancellation.CancellationException

/** A cryptographic operation failed. */
open class CryptoOperationFailed(message: String) : RuntimeException(message)
/** The requested algorithm, key or configuration is not supported, for example because no loaded provider can handle it. */
open class UnsupportedCryptoException(message: String? = null, cause: Throwable? = null) :
    UnsupportedOperationException(message, cause)

@PublishedApi
internal fun Throwable.nonFatalOrThrow(): Throwable {
    if (this is CancellationException || isPlatformFatal()) throw this
    return this
}

internal expect fun Throwable.isPlatformFatal(): Boolean

@PublishedApi
internal inline fun <T> runCatchingNonFatal(block: () -> T): Result<T> =
    runCatching(block).onFailure { it.nonFatalOrThrow() }
