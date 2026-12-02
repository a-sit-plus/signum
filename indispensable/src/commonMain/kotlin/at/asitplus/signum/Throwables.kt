package at.asitplus.signum

/** A cryptographic operation failed. */
open class CryptoOperationFailed(message: String) : RuntimeException(message)

/**
 * The requested algorithm, key or configuration is unsupported. In a provider callback this declines the request,
 * allowing the next provider to handle it. If all providers decline, the registry throws a fresh exception using
 * only service and request type metadata.
 */
open class UnsupportedCryptoException(message: String? = null, cause: Throwable? = null) :
    UnsupportedOperationException(message, cause)
