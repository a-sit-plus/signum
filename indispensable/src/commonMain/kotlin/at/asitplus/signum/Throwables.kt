package at.asitplus.signum

/** A cryptographic operation failed. */
open class CryptoOperationFailed(message: String) : RuntimeException(message)
/** The requested algorithm, key or configuration is not supported, for example because no loaded provider can handle it. */
open class UnsupportedCryptoException(message: String? = null, cause: Throwable? = null) :
    UnsupportedOperationException(message, cause)

