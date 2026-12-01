package at.asitplus.signum.indispensable.pki

import kotlin.time.Instant


/**
 * Base class of the failures signalled by certificate and certificate chain validation.
 *
 * [certificateIndex] optionally identifies the offending certificate within the validated chain; when set, it is appended to [message].
 */
open class CertificateException(
    message: String? = null,
    cause: Throwable? = null,
    var certificateIndex: Int? = null
) : Throwable(message, cause) {
    override val message: String?
        get() = super.message?.let { msg ->
            if (certificateIndex != null) "$msg (certificate index $certificateIndex)" else msg
        } ?: if (certificateIndex != null) "Certificate error at index $certificateIndex" else null
}

/** A certificate chain validator reported a failure. */
class CertificateChainValidatorException(message: String) : CertificateException(message)
/** Base class for certificate validity failures. */
sealed class CertificateValidityException(message: String) : CertificateException(message)
/** Signals an invalid certificate serial number. */
class CertificateSerialNumberException(message: String) : CertificateValidityException(message)
/** Signals an empty subject combined with a Subject Alternative Name extension that is not marked critical. */
class SanNotCriticalWithEmptySubjectException(message: String) : CertificateValidityException(message)
/** Signals a key usage violation. */
class KeyUsageException(message: String) : CertificateException(message)
/** Signals an extended key usage violation. */
class ExtendedKeyUsageException(message: String) : CertificateException(message)
/** Base class for failures of the time-based validity check of a certificate. */
sealed class CertificateTimeValidityException(message: String) : CertificateException(message)
/** The certificate is not valid yet: [checkedAt] is before [validFrom]. */
class CertificateNotYetValidException(val validFrom: Instant, val checkedAt: Instant) :
    CertificateTimeValidityException("certificate not valid until ${validFrom}. Checked at $checkedAt")

/** The certificate has expired: [checkedAt] is after [validUntil]. */
class CertificateExpiredException(val validUntil: Instant, val checkedAt: Instant) :
    CertificateTimeValidityException("certificate expired on ${validUntil}. Checked at $checkedAt")

/** Signals a malformed certificate validity period. */
class InvalidCertificateValidityPeriodException(message: String) : CertificateTimeValidityException(message)
/** Base class for Basic Constraints failures. */
sealed class BasicConstraintsException(message: String) : CertificateException(message)
/** Signals a missing Basic Constraints extension. */
class MissingBasicConstraintsException(message: String) : BasicConstraintsException(message)
/** Signals a Basic Constraints extension that is not marked critical. */
class NonCriticalBasicConstraintsException(message: String) : BasicConstraintsException(message)
/** Signals a missing CA flag in the Basic Constraints extension. */
class MissingCaFlagException(message: String) : BasicConstraintsException(message)
/** Signals a violated path length constraint. */
class PathLenConstraintViolationException(message: String) : BasicConstraintsException(message)

/** Signals a name constraints violation. */
class NameConstraintsException(message: String) : CertificateException(message)
/** Signals an invalid or unprocessable general name. */
class GeneralNameException(message: String) : CertificateException(message)
/** Signals a certificate policy processing failure. */
class CertificatePolicyException(message: String) : CertificateException(message)
/** Base class for trust anchor failures. */
sealed class TrustAnchorException(message: String) : CertificateException(message)
/** Signals that no trusted issuer was found. */
class NoTrustedIssuerFoundException(message: String) : TrustAnchorException(message)
/** Signals a mismatch between the trust anchor key and the key it is checked against. */
class TrustAnchorKeyMismatchException(message: String) : TrustAnchorException(message)
/** Base class for Subject Key Identifier and Authority Key Identifier failures. */
sealed class KeyIdentifierException(message: String) : CertificateException(message)
/** Signals a missing Subject Key Identifier extension. */
class MissingSubjectKeyIdentifierException(message: String) : KeyIdentifierException(message)
/** Signals a Subject Key Identifier extension that is marked critical. */
class CriticalSubjectKeyIdentifierException(message: String) : KeyIdentifierException(message)
/** Signals a missing Authority Key Identifier extension. */
class MissingAuthorityKeyIdentifierException(message: String) : KeyIdentifierException(message)
/** Signals an Authority Key Identifier extension that is marked critical. */
class CriticalAuthorityKeyIdentifierException(message: String) : KeyIdentifierException(message)