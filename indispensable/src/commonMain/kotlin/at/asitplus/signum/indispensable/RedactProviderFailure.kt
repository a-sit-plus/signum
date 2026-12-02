package at.asitplus.signum.indispensable

import at.asitplus.nonFatalOrThrow

/**
 * Runs [block] on confidential input. On a non-fatal failure, throws an [IllegalArgumentException] carrying only
 * [safeDescription], with no original message, cause or suppressed exceptions. The description must contain
 * only public information. Cancellation and fatal errors propagate unchanged.
 */
inline fun <T> redactProviderFailure(safeDescription: String, block: () -> T): T = try {
    block()
} catch (failure: Throwable) {
    val _ = failure.nonFatalOrThrow()
    throw IllegalArgumentException(safeDescription)
}
