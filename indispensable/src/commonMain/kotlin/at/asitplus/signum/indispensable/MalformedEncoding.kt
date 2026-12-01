package at.asitplus.signum.indispensable

import at.asitplus.awesn1.Asn1Exception
import at.asitplus.signum.MalformedEncodingException
import at.asitplus.signum.ProviderOperationFailed
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import kotlinx.serialization.SerializationException

/**
 * Runs [parse] for a **public** value whose type a codec provider has already recognised (for example by its OID), and
 * turns a parse failure into a [MalformedEncodingException], which declines the value while keeping the parser's
 * message for debugging. Only [Asn1Exception], [SerializationException] and [IllegalArgumentException] (such as a
 * constructor invariant) count as parse failures; anything else propagates unchanged.
 *
 * A [ProviderOperationFailed] or [UnsupportedCryptoException] from a nested lookup that a decoder wrapped into one of
 * these types is rethrown unwrapped, so that a terminal failure stays terminal and a nested decline stays a decline.
 *
 * Never use this for private or confidential input: decline those with a plain [UnsupportedCryptoException] instead
 * (see [parsingPrivateEncoding]).
 *
 * @param what a short, safe description of the recognised value, such as `"BasicConstraints extension"`
 */
@SignumInternals
inline fun <T> parsingPublicEncoding(what: String, parse: () -> T): T =
    try {
        parse()
    } catch (e: Asn1Exception) {
        throw malformedPublicEncoding(what, e)
    } catch (e: SerializationException) {
        throw malformedPublicEncoding(what, e)
    } catch (e: IllegalArgumentException) {
        throw malformedPublicEncoding(what, e)
    }

/**
 * Like [parsingPublicEncoding], for private or confidential input (private keys and the like): a parse failure
 * declines with a plain [UnsupportedCryptoException] that only names [what]. It carries neither the parser's message
 * nor a cause, because both may contain the private input.
 */
@SignumInternals
inline fun <T> parsingPrivateEncoding(what: String, parse: () -> T): T =
    try {
        parse()
    } catch (e: Asn1Exception) {
        throw malformedPrivateEncoding(what, e)
    } catch (e: SerializationException) {
        throw malformedPrivateEncoding(what, e)
    } catch (e: IllegalArgumentException) {
        throw malformedPrivateEncoding(what, e)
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
