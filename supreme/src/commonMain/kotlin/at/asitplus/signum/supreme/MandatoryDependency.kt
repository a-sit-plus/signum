package at.asitplus.signum.supreme

import at.asitplus.signum.ProviderOperationFailed
import at.asitplus.signum.UnsupportedCryptoException

/**
 * Runs [block], a nested lookup that a provider callback cannot do without. An [UnsupportedCryptoException] escaping
 * it would otherwise count as a decline of the outer request; here it means the outer provider accepted a request it
 * cannot complete, so it becomes a [ProviderOperationFailed] (safe labels only, no cause), which ends the lookup.
 */
internal inline fun <T> mandatoryDependency(operation: String, provider: String, block: () -> T): T =
    try {
        block()
    } catch (_: UnsupportedCryptoException) {
        throw ProviderOperationFailed(operation, provider, "missing mandatory dependency")
    }
