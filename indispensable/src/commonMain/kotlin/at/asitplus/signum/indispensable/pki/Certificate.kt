package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.allDistinctByOids
import at.asitplus.signum.runCatchingNonFatal
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import kotlin.time.Clock
import kotlin.time.Instant

/** Signed certificate contents, with the original decoded source retained separately. */
class Certificate(
    val tbsCertificate: TbsCertificate,
    val signatureValue: AbstractSignature,
) : WithSourceRepresentation {

    override val sourceRepresentation = SourceRepresentationStorage()

    init {
        require(tbsCertificate.extensions.allDistinctByOids()) {
            "Multiple extensions with the same OID found"
        }
    }

    // TODO: the cursed workaround because this language sucks
    val signature by lazy { signatureValue.withSignatureAlgorithm(tbsCertificate.signatureAlgorithm) }

    /** convenience getter for the contained [TbsCertificate.publicKey] */
    val publicKey: PublicKey get() = tbsCertificate.publicKey

    val signatureAlgorithm: SignatureAlgorithm get() = tbsCertificate.signatureAlgorithm

    /** OIDs of all extensions marked critical. */
    val criticalExtensionOids: Set<ObjectIdentifier>
        get() = tbsCertificate.extensions.asSequence().filter { it.critical }.map { it.oid }.toSet()

    /**
     * A certificate is self-issued if subject and issuer are the same (not the same as self-signed).
     */
    val isSelfIssued: Boolean
        get() = tbsCertificate.subjectName == tbsCertificate.issuerName

    /** Whether this certificate is expired at [date].
     *
     * RFC 5280 only allows second granularities in the validity interval, with
     * two conflicting interpretations of how to handle the validity check:
     *
     * 1. Comparisons are performed at the granularity of the encoded
     *    representation, i.e. `floor(time)`. Under this interpretation,
     *    the chain is valid, since the entire millisecond interval `[0, .999...]`
     *    is truncated to `0`.
     * 2. Comparisons are instantaneous. Under this interpretation the chain
     *    is **invalid**, since 5 milliseconds after the `notAfter` is factually
     *    after the `notAfter`.
     *
     * There is no clear "winning" interpretation here, although
     * CAs in the Web PKI have filed and handled compliance reports based on
     * interpretation (1). **Hence, we truncate to seconds precision**.
     *
     */
    fun isExpired(date: Instant = Clock.System.now()): Boolean =
        date.epochSeconds > tbsCertificate.validUntil.epochSeconds

    /** Whether this certificate is not yet valid at [date].
     *
     * RFC 5280 only allows second granularities in the validity interval, with
     * two conflicting interpretations of how to handle the validity check:
     *
     * 1. Comparisons are performed at the granularity of the encoded
     *    representation, i.e. `floor(time)`. Under this interpretation,
     *    the chain is valid, since the entire millisecond interval `[0, .999...]`
     *    is truncated to `0`.
     * 2. Comparisons are instantaneous. Under this interpretation the chain
     *    is **invalid**, since 5 milliseconds after the `notAfter` is factually
     *    after the `notAfter`.
     *
     * There is no clear "winning" interpretation here, although
     * CAs in the Web PKI have filed and handled compliance reports based on
     * interpretation (1). **Hence, we truncate to seconds precision**.
     *
     */
    fun isNotYetValid(date: Instant = Clock.System.now()): Boolean =
        date.epochSeconds < tbsCertificate.validFrom.epochSeconds

    override fun equals(other: Any?): Boolean = this === other || (
        other is Certificate && tbsCertificate == other.tbsCertificate &&
            Signature.signaturesEqual(signatureAlgorithm, signatureValue, other.signatureAlgorithm, other.signatureValue)
    )

    override fun hashCode(): Int =
        31 * tbsCertificate.hashCode()

    override fun toString(): String = runCatchingNonFatal {
        "Certificate(tbsCertificate=$tbsCertificate, signature=$signature)"
    }.getOrElse { "Certificate(semantic content unavailable)" }

    companion object
}

/** A list of [Certificate]s. [leaf] is the first and [root] the last element. */
typealias CertificateChain = List<Certificate>

/** The first certificate of the chain. */
val CertificateChain.leaf: Certificate get() = first()
/** The last certificate of the chain. */
val CertificateChain.root: Certificate get() = last()

/** Returns the first extension of type [T] (e.g. a typed [CertificateExtension]), or `null`. */
inline fun <reified T : CertificateExtension> Certificate.findExtension(): T? =
    tbsCertificate.extensions.firstNotNullOfOrNull { it as? T }

