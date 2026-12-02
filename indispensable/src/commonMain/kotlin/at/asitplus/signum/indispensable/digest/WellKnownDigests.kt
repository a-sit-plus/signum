package at.asitplus.signum.indispensable.digest

import at.asitplus.awesn1.*
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.signum.Enumeration
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.io.TransformingSerializerTemplate
import at.asitplus.signum.indispensable.mac.Asn1MACAlgorithmProvider
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCode
import at.asitplus.signum.indispensable.misc.BitLength
import at.asitplus.signum.indispensable.misc.bit
import kotlinx.serialization.builtins.serializer

/** Digest values compare by algorithm name; retained source representations belong to each instance. */
sealed class WellKnownDigest(
    override val name: String,
    override val inputBlockSize: BitLength, override val outputLength: BitLength,
    val oid: ObjectIdentifier
) : Digest {

    override val sourceRepresentation = SourceRepresentationStorage()

    class SHA1 internal constructor() : WellKnownDigest("SHA1", 512.bit, 160.bit, KnownOIDs.sha1)
    class SHA256 internal constructor() : WellKnownDigest("SHA256", 512.bit, 256.bit, KnownOIDs.sha_256)
    class SHA384 internal constructor() : WellKnownDigest("SHA384", 1024.bit, 384.bit, KnownOIDs.sha_384)
    class SHA512 internal constructor() : WellKnownDigest("SHA512", 1024.bit, 512.bit, KnownOIDs.sha_512)

    final override fun equals(other: Any?) = other is WellKnownDigest && name == other.name
    final override fun hashCode() = name.hashCode()
    final override fun toString() = name

    companion object : Enumeration<WellKnownDigest> {
        val SHA1: WellKnownDigest = SHA1()
        val SHA256: WellKnownDigest = SHA256()
        val SHA384: WellKnownDigest = SHA384()
        val SHA512: WellKnownDigest = SHA512()
        // Cached because this set is static (closed) and never changes at runtime.
        // If this type is ever opened to providers, this must become a computed getter (e.g. via providerEntries),
        // since provider registration stays mutable after first access.
        override val entries: Set<WellKnownDigest> by lazy {
            setOf(SHA1, SHA256, SHA384, SHA512)
        }
    }

    object Serializer : TransformingSerializerTemplate<WellKnownDigest, String>(
        parent = String.serializer(),
        encodeAs = WellKnownDigest::toString,
        decodeAs = { s -> entries.first { it.name == s } }
    )
}

private fun nullOrNull(it: Asn1Element?) = (it == null) || (it == Asn1Null)

/**
 * Built-in [Asn1DigestAlgorithmProvider] for the well-known digests. Returns `null` for unknown OIDs; a known OID with
 * parameters other than absent or NULL throws [UnsupportedCryptoException].
 */
object IndispensableDigestsAlgorithmProviderAsn1: Asn1DigestAlgorithmProvider {
    override fun encodeToAsn1(value: Digest): X509AlgorithmIdentifier? =
        (value as? WellKnownDigest)?.let { X509AlgorithmIdentifier(it.oid, null) }

    override fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier): Digest? {
        val known = WellKnownDigest.entries.firstOrNull { it.oid == algorithmIdentifier.oid } ?: return null
        // parameters must be either absent (kotlin null) or NULL (ASN.1 null)
        // canonical: absent
        if (!nullOrNull(algorithmIdentifier.parameters))
            throw UnsupportedCryptoException("Malformed digest algorithm identifier: unexpected parameters")
        return known.let {
            /** copy with independent source representation */
            when (it) {
                is WellKnownDigest.SHA1 -> WellKnownDigest.SHA1()
                is WellKnownDigest.SHA256 -> WellKnownDigest.SHA256()
                is WellKnownDigest.SHA384 -> WellKnownDigest.SHA384()
                is WellKnownDigest.SHA512 -> WellKnownDigest.SHA512()
            }
        }
    }
}

/**
 * Built-in [Asn1MACAlgorithmProvider] for HMAC. Returns `null` for unknown OIDs; a known OID with parameters other than
 * absent or NULL throws [UnsupportedCryptoException].
 */
object IndispensableHMACProvider: Asn1MACAlgorithmProvider {
    override fun encodeToAsn1(value: MessageAuthenticationCode): X509AlgorithmIdentifier? =
        (value as? HMAC)?.let { X509AlgorithmIdentifier(it.oid, Asn1Null) }

    override fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier): MessageAuthenticationCode? {
        val known = WellKnownDigest.entries.asSequence().map(HMAC::byDigest)
            .firstOrNull { it.oid == algorithmIdentifier.oid } ?: return null
        // permissive: parameters must be either absent (kotlin null) or NULL (ASN.1 null)
        // canonical: ASN.1 null
        if (!nullOrNull(algorithmIdentifier.parameters))
            throw UnsupportedCryptoException("Malformed HMAC algorithm identifier: unexpected parameters")
        /** copy with independent source representation */
        return HMAC(known.digest, known.oid)
    }
}
