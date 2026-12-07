package at.asitplus.signum.indispensable.digest

import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.signum.Enumeration
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.WithSourceRepresentation
import at.asitplus.signum.indispensable.installIndispensable
import at.asitplus.signum.indispensable.misc.BitLength
import at.asitplus.signum.indispensable.misc.getWithStreamingInput
import at.asitplus.signum.providerEntries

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

    companion object : Enumeration<Digest> {
        init { Signum.installIndispensable() }

        /** Currently known digests, as contributed by registered [Asn1DigestAlgorithmProvider]s. */
        override val entries: Set<Digest>
            @OptIn(SignumInternals::class)
            get() = providerEntries<Asn1DigestAlgorithmProvider, _> { knownAlgorithms }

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

    /** Digests this provider knows. Contributes to [Digest.entries]. */
    val knownAlgorithms: Iterable<Digest> get() = emptyList()
}
// @Service
/** Provider contract for computing digests. */
interface DigestOperationProvider {
    /**
     * If the [digest] in question is supported by this provider, return the digest value of the concatenation of
     * [data]. Null and non-fatal exceptions decline the request.
     *
     * [data] may be one-shot or stream-backed. After obtaining its iterator, a provider failure ends the operation.
     * Returning null or throwing [UnsupportedCryptoException] at that point causes an [IllegalStateException].
     */
    suspend fun doDigest(digest: Digest, data: Sequence<ByteArray>): ByteArray?
}

/**
 * Computes this digest over the concatenation of [data], as determined by the loaded [DigestOperationProvider]s.
 *
 * A provider may decline only before obtaining the iterator for [data].
 * @throws at.asitplus.signum.UnsupportedCryptoException if no provider supports this digest
 * @throws IllegalStateException if a provider declines after obtaining the iterator
 */
suspend fun Digest.digest(data: Sequence<ByteArray>): ByteArray =
    ServiceLoader.load<DigestOperationProvider>().getWithStreamingInput(this, data, "Digest computation") { digest, input ->
        doDigest(digest, input)
    }
/** Computes this digest over [data]. */
suspend fun Digest.digest(data: ByteArray) = digest(sequenceOf(data))
