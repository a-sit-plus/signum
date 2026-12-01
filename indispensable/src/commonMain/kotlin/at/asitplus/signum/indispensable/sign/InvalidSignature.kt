package at.asitplus.signum.indispensable.sign

/**
 * Thrown by [SignatureVerifier.verify] when a signature is cryptographically invalid for the given data and key.
 * Lives in _Indispensable_ so that every verifier, including those of third-party providers, reports failure the same way.
 */
class InvalidSignature(message: String, cause: Throwable? = null) : Throwable(message, cause)
