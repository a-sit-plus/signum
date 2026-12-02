package at.asitplus.signum.indispensable.misc

import at.asitplus.nonFatalOrThrow
import at.asitplus.signum.ServiceLoader.ServiceProviders
import at.asitplus.signum.UnsupportedCryptoException

/** Once a provider obtains the iterator, the input may no longer be replayable. */
internal inline fun <Provider : Any, reified Request, Value : Any> ServiceProviders<Provider>.getWithStreamingInput(
    what: Request,
    input: Sequence<ByteArray>,
    operation: String,
    loadBlock: Provider.(Request, Sequence<ByteArray>) -> Value?,
): Value {
    var consumed = false
    val guarded = Sequence {
        consumed = true
        input.iterator()
    }
    return get(what) { request ->
        val failure = try {
            loadBlock(request, guarded)?.let { return@get Result.success(it) }
            null
        } catch (e: Throwable) {
            e.nonFatalOrThrow()
        }
        if (!consumed) {
            if (failure != null) throw failure
            return@get null
        }
        val terminalFailure = if (failure == null || failure is UnsupportedCryptoException)
            IllegalStateException("$operation provider declined after obtaining the input iterator", failure)
        else failure
        // A non-null result ends lookup. Unwrap the failure after leaving the registry.
        Result.failure(terminalFailure)
    }.getOrThrow()
}
