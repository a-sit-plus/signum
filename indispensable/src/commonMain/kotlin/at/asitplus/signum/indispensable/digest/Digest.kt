package at.asitplus.signum.indispensable.digest

import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.WithSourceRepresentation
import at.asitplus.signum.indispensable.installIndispensable
import at.asitplus.signum.indispensable.misc.BitLength
import at.asitplus.signum.indispensable.misc.ConsumptionGuardedSequence
import at.asitplus.signum.indispensable.misc.attempt

/** A digest (hash function) algorithm. */
interface Digest : WithSourceRepresentation {
    val name: String
    /** The hash function operates by repeatedly ingesting blocks of this length. Used by RFC 9380 et al. */
    val inputBlockSize: BitLength
    /** The length of the hash function's fixed-length digest values */
    val outputLength: BitLength

    @SignumInternals
    class Unknown internal constructor(
        source: X509AlgorithmIdentifier,
        lookupResult: UnsupportedCryptoException,
    ) : Digest, ServiceLoader.UnknownShim(source, lookupResult) {
        override val name get() = fails
        override val inputBlockSize get() = fails
        override val outputLength get() = fails
    }

    companion object {
        init { Signum.installIndispensable() }
        val SHA1 inline get() = WellKnownDigest.SHA1
        val SHA256 inline get() = WellKnownDigest.SHA256
        val SHA384 inline get() = WellKnownDigest.SHA384
        val SHA512 inline get() = WellKnownDigest.SHA512
    }
}

// @Service
/** Provider contract for converting [Digest]s to and from their `AlgorithmIdentifier` form. */
interface Asn1DigestAlgorithmProvider {
    /** Return the ASN.1 representation, or null if this provider does not support the value. */
    fun encodeToAsn1(value: Digest): X509AlgorithmIdentifier? = null

    /** Parse a [Digest] from its [X509AlgorithmIdentifier] form */
    fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier): Digest?
}
// @Service
/** Provider contract for computing digests. */
interface DigestOperationProvider {
    /**
     * If the [digest] in question is supported by this provider, return the digest value of the concatenation of
     * [data]; otherwise, return `null` or throw [at.asitplus.signum.UnsupportedCryptoException].
     *
     * [data] may be one-shot or stream-backed, so it is offered to one provider only: a provider must decline
     * **before** obtaining its iterator. A decline after that fails the whole call with
     * [at.asitplus.signum.ProviderOperationFailed]; the input is never passed on to another provider.
     */
    suspend fun doDigest(digest: Digest, data: Sequence<ByteArray>): ByteArray?
}

/**
 * Computes this digest over the concatenation of [data], as determined by the loaded [DigestOperationProvider]s.
 *
 * [data] is iterated at most once. If the provider that started reading it fails or declines,
 * [at.asitplus.signum.ProviderOperationFailed] is thrown and no other provider is consulted.
 * @throws at.asitplus.signum.UnsupportedCryptoException if no provider supports this digest
 * @throws at.asitplus.signum.ProviderOperationFailed if the selected provider fails
 */
suspend fun Digest.digest(data: Sequence<ByteArray>): ByteArray {
    val guarded = ConsumptionGuardedSequence(data)
    return ServiceLoader.load<DigestOperationProvider>().getSuspending(this) { digest ->
        guarded.attempt("Digest computation", this) { doDigest(digest, guarded) }
    }
}
/** Computes this digest over [data]. */
suspend fun Digest.digest(data: ByteArray) = digest(sequenceOf(data))
