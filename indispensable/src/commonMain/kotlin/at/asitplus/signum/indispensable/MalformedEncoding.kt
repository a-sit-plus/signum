package at.asitplus.signum.indispensable

import at.asitplus.awesn1.Asn1Exception
import at.asitplus.nonFatalOrThrow
import at.asitplus.signum.MalformedEncodingException
import at.asitplus.signum.ProviderOperationFailed
import at.asitplus.signum.UnsupportedCryptoException
import kotlinx.serialization.SerializationException
import kotlin.reflect.KClass

/**
 * Exception types recognised by the default malformed-encoding helpers.
 * [SerializationException] is listed separately so a caller can remove [IllegalArgumentException] and still match it.
 */
val DEFAULT_MALFORMED_ENCODING_EXCEPTION_TYPES: List<KClass<out Throwable>> = buildList {
    add(Asn1Exception::class)
    add(SerializationException::class)
    add(IllegalArgumentException::class)
}

/** Declines malformed public input using [DEFAULT_MALFORMED_ENCODING_EXCEPTION_TYPES]. */
inline fun <T> declineOnMalformedPublicEncoding(what: String, decode: () -> T): T =
    declineOnMalformedPublicEncoding(what, DEFAULT_MALFORMED_ENCODING_EXCEPTION_TYPES, decode)

/**
 * Runs [decode] for a public value whose format the codec has recognised. A matching failure declines with
 * [MalformedEncodingException], retaining the parser's message and cause for debugging.
 *
 * Cancellation, fatal errors, JVM interruption and explicit SPI exceptions propagate unchanged. If a matching
 * failure wraps a [ProviderOperationFailed] or [UnsupportedCryptoException], the nested lookup outcome propagates.
 *
 * For confidential input, use [declineOnMalformedPrivateEncoding].
 *
 * @param what a short, safe description of the recognised value, such as `"BasicConstraints extension"`
 * @param malformedExceptionTypes the complete list of exception types to match, including their subclasses.
 * Unmatched failures propagate unchanged.
 */
inline fun <T> declineOnMalformedPublicEncoding(
    what: String,
    malformedExceptionTypes: List<KClass<out Throwable>>,
    decode: () -> T,
): T =
    try {
        decode()
    } catch (e: Throwable) {
        if (!e.matchesMalformedEncoding(malformedExceptionTypes)) throw e
        throw malformedPublicEncoding(what, e)
    }

/** Declines malformed confidential input using [DEFAULT_MALFORMED_ENCODING_EXCEPTION_TYPES]. */
inline fun <T> declineOnMalformedPrivateEncoding(what: String, decode: () -> T): T =
    declineOnMalformedPrivateEncoding(what, DEFAULT_MALFORMED_ENCODING_EXCEPTION_TYPES, decode)

/**
 * Runs [decode] for a confidential value whose format the codec has recognised. A matching failure declines with
 * a plain [UnsupportedCryptoException] containing only [what]. The decline omits the parser's message and cause.
 * The control-flow rules of [declineOnMalformedPublicEncoding] apply. Wrapped terminal SPI failures propagate
 * unchanged, and wrapped SPI declines are redacted.
 *
 * @param what a short, safe description of the recognised format, such as `"PKCS#8 private key"`
 * @param malformedExceptionTypes the complete list of exception types to match, including their subclasses.
 * Unmatched failures propagate unchanged.
 */
inline fun <T> declineOnMalformedPrivateEncoding(
    what: String,
    malformedExceptionTypes: List<KClass<out Throwable>>,
    decode: () -> T,
): T =
    try {
        decode()
    } catch (e: Throwable) {
        if (!e.matchesMalformedEncoding(malformedExceptionTypes)) throw e
        throw malformedPrivateEncoding(what, e)
    }

@PublishedApi
internal fun Throwable.matchesMalformedEncoding(exceptionTypes: List<KClass<out Throwable>>): Boolean {
    val failure = nonFatalOrThrow()
    return failure !is ProviderOperationFailed && failure !is UnsupportedCryptoException &&
        exceptionTypes.any { it.isInstance(failure) }
}

/** The first [ProviderOperationFailed] or [UnsupportedCryptoException] in the cause chain of [failure], if any. */
private fun nestedLookupOutcome(failure: Throwable): Throwable? {
    var current: Throwable? = failure
    var depth = 0
    while (current != null && depth++ < 32) {
        if (current is ProviderOperationFailed || current is UnsupportedCryptoException) return current
        current = current.cause
    }
    return null
}

@PublishedApi
internal fun malformedPublicEncoding(what: String, failure: Throwable): Throwable =
    nestedLookupOutcome(failure) ?: MalformedEncodingException("Malformed $what: ${failure.message}", failure)

@PublishedApi
internal fun malformedPrivateEncoding(what: String, failure: Throwable): Throwable =
    (nestedLookupOutcome(failure) as? ProviderOperationFailed)
        ?: UnsupportedCryptoException("Malformed or unsupported $what")
