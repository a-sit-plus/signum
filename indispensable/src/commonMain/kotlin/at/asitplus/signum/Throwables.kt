package at.asitplus.signum

/** A cryptographic operation failed. */
open class CryptoOperationFailed(message: String) : RuntimeException(message)

/**
 * The requested algorithm, key or configuration is not supported, for example because no loaded provider can handle it.
 *
 * Inside a provider callback, this exception is a **decline**: when it escapes a provider, the [ServiceLoader] tries
 * the next provider, exactly as if the provider had returned `null`. This holds regardless of where the exception
 * originates, including a nested lookup that the provider performed and that found no provider of its own.
 * A provider must only decline before it has consumed input, transferred key material or made durable changes.
 * Once it has done any of these, it must throw [ProviderOperationFailed] instead. Signum enforces this only for the
 * streamed input of digests and MACs; for key import, key generation and other side effects, the provider is
 * responsible, including for an [UnsupportedCryptoException] escaping a nested lookup it performed after acting.
 *
 * If every provider declines, the lookup throws an [UnsupportedCryptoException] whose message only names the
 * operation and the declining providers. It never carries the input, provider messages or suppressed exceptions, and
 * has no cause unless a provider reported malformed public data with [MalformedEncodingException].
 */
open class UnsupportedCryptoException(message: String? = null, cause: Throwable? = null) :
    UnsupportedOperationException(message, cause)

/**
 * A codec provider recognised a value (for example by its OID) but its **public** encoding is malformed.
 *
 * This is a decline: the next provider may still recover the value. If no provider does, the lookup's
 * [UnsupportedCryptoException] keeps this exception as its cause and repeats its message, so that a parse error on
 * public data stays debuggable. Decoders that keep unrecognised values (such as unknown extensions or names) keep a
 * malformed one the same way, with its original encoding.
 *
 * Only use it for public data whose parse diagnostics carry no secrets: never for private keys or other confidential
 * input, and never with a provider's own backend messages.
 */
open class MalformedEncodingException(message: String, cause: Throwable? = null) :
    UnsupportedCryptoException(message, cause)

/**
 * A provider accepted a request and failed to complete it. This is a **terminal** failure: when it escapes a provider,
 * the [ServiceLoader] stops the lookup immediately and no other provider is consulted, just as with a
 * `CancellationException`.
 *
 * A provider can throw this exception explicitly. Such an instance escapes the lookup unchanged, so the provider is
 * responsible for keeping its message free of secrets. A provider can also let ordinary exceptions escape (for example
 * an `IOException` from a remote backend). Signum converts these, and every other non-fatal provider error that is
 * neither a decline nor cancellation, into a [ProviderOperationFailed] built from safe labels only. The original
 * exception's message, cause and suppressed exceptions are not retained, because they may contain input data or key
 * material.
 *
 * A provider must throw this exception, rather than decline with [UnsupportedCryptoException], once it has consumed
 * input, transferred key material or made durable changes, and when a mandatory dependency it looked up is missing.
 *
 * @property operation a safe label for the requested operation, such as the provider interface and the requested type
 * @property provider a safe label for the failing provider, or `null` if the provider did not name itself
 * @property failureType the simple class name of the original error that Signum converted, or `null` for an explicitly
 * thrown instance
 */
open class ProviderOperationFailed(
    val operation: String,
    val provider: String? = null,
    val failureType: String? = null,
    message: String = defaultMessage(operation, provider, failureType),
) : CryptoOperationFailed(message) {
    private companion object {
        fun defaultMessage(operation: String, provider: String?, failureType: String?) = buildString {
            append(operation)
            append(" failed")
            if (provider != null) append(" in provider ").append(provider)
            if (failureType != null) append(" (").append(failureType).append(')')
        }
    }
}
