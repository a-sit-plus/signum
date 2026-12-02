package at.asitplus.signum.indispensable.misc

import at.asitplus.signum.UnsupportedCryptoException

/**
 * Streaming input handed to one provider after another. Obtaining the [iterator] counts as consumption: the input may
 * be one-shot or stream-backed, so after a provider has started reading it, no other provider may see it.
 */
internal class ConsumptionGuardedSequence<T>(private val inner: Sequence<T>) : Sequence<T> {
    var consumed = false
        private set

    override fun iterator(): Iterator<T> {
        consumed = true
        return inner.iterator()
    }
}

/**
 * Runs one provider's attempt on guarded streaming [input]. A decline (`null` or [UnsupportedCryptoException]) before
 * the provider obtained the iterator passes on to the next provider; a decline after that fails the call with a
 * [IllegalStateException], because the input cannot be offered again.
 */
internal inline fun <R : Any> ConsumptionGuardedSequence<*>.attempt(operation: String, block: () -> R?): R? {
    val result = try {
        block()
    } catch (decline: UnsupportedCryptoException) {
        if (consumed) throw lateDecline(operation)
        throw decline
    }
    if (result == null && consumed) throw lateDecline(operation)
    return result
}

private fun lateDecline(operation: String) =
    IllegalStateException("$operation provider declined after obtaining the input iterator")
