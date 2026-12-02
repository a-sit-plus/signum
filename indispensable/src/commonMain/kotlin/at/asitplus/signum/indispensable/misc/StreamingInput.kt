package at.asitplus.signum.indispensable.misc

import at.asitplus.signum.UnsupportedCryptoException

/**
 * Streaming input handed to one provider after another. Obtaining the [iterator] counts as consumption: the input may
 * be one-shot or stream-backed, so after a provider has started reading it, no other provider may see it.
 */
internal class ConsumptionGuardedSequence<T>(private val inner: Sequence<T>) : Sequence<T> {
    private var consumed = false

    override fun iterator(): Iterator<T> {
        consumed = true
        return inner.iterator()
    }

    fun checkCanDecline(operation: String, failure: Throwable?) {
        if (!consumed) return
        if (failure == null || failure is UnsupportedCryptoException) {
            throw IllegalStateException("$operation provider declined after obtaining the input iterator", failure)
        }
        throw failure
    }
}
