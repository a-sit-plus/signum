package at.asitplus.signum.indispensable.pki

import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import kotlinx.serialization.SerializationException

/**
 * A certificate chain as it travels in a JOSE `x5c`, an attestation or a COSE `x5chain`: the DER encoding of each
 * certificate, leaf first.
 *
 * Decoding a message does not parse the certificates; [parsed] does, on first access. So a message with a malformed
 * or unsupported certificate still decodes, and you decide whether you need the chain at all. Equality compares the
 * bytes.
 *
 * Holding the bytes establishes no trust: validate the [parsed] chain against your trust anchors before you rely on
 * it.
 *
 * @throws SerializationException (an [IllegalArgumentException]) if the chain holds no certificate
 */
class CertificateChainBytes private constructor(
    private val der: List<ByteArray>,
    private val known: CertificateChain?,
) {
    /** Holds a copy of [encoded], the DER encodings of the certificates, leaf first. */
    constructor(encoded: List<ByteArray>) : this(encoded.map { it.copyOf() }, null)

    init {
        if (der.isEmpty()) throw SerializationException("A certificate chain holds at least one certificate")
    }

    /** The number of certificates. */
    val size: Int get() = der.size

    /** Copies of the DER encodings of the certificates, leaf first. */
    val encoded: List<ByteArray> get() = der.map { it.copyOf() }

    /**
     * The certificates, parsed on first access. A failure is not cached: every access parses again and throws again.
     * @throws SerializationException or [at.asitplus.awesn1.Asn1Exception] if a certificate is malformed or is no
     * certificate
     */
    val parsed: CertificateChain by lazy { known ?: der.map { Certificate.fromAsn1(it) } }

    override fun equals(other: Any?): Boolean = this === other ||
        (other is CertificateChainBytes && der.size == other.der.size &&
            der.indices.all { der[it].contentEquals(other.der[it]) })

    override fun hashCode(): Int = der.fold(1) { hash, certificate -> 31 * hash + certificate.contentHashCode() }

    companion object {
        /**
         * Holds the DER encodings of [chain], and [chain] itself as [parsed]. Decoded certificates keep their source,
         * so this does not re-encode them.
         * @throws SerializationException (an [IllegalArgumentException]) if [chain] is empty
         */
        @kotlin.jvm.JvmStatic
        @kotlin.jvm.JvmName("fromCertificates")
        operator fun invoke(chain: CertificateChain): CertificateChainBytes =
            CertificateChainBytes(chain.map { it.asn1.toDer() }, chain)
    }

    override fun toString(): String = "CertificateChainBytes($size certificate${if (size == 1) "" else "s"})"
}
