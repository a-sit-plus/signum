package at.asitplus.signum.indispensable

import at.asitplus.nonFatalOrThrow
import at.asitplus.signum.SignumInternals

/**
 * Signum-internal: used by the built-in private-key codecs and converters. Not part of the extension API; provider
 * implementers keep secrets out of their exceptions themselves.
 *
 * Runs [block] on confidential input. On a non-fatal failure, throws an [IllegalArgumentException] carrying only
 * [safeDescription], with no original message, cause or suppressed exceptions. Cancellation and fatal errors
 * propagate unchanged.
 */
@SignumInternals
inline fun <T> redactProviderFailure(safeDescription: String, block: () -> T): T = try {
    block()
} catch (failure: Throwable) {
    val _ = failure.nonFatalOrThrow()
    throw IllegalArgumentException(safeDescription)
}
