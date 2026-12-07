package at.asitplus.signum.supreme.os

import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateExtension
import kotlinx.serialization.Serializable
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray
import kotlin.jvm.JvmInline

/**
 * The digests an EC or RSA key in a [JKSProvider] supports, recorded in a proprietary, non-critical extension of the
 * key's self-signed certificate ([JKSProvider.SUPPORTED_DIGESTS_EXTENSION_OID]), because a Java key store keeps no such
 * metadata itself. `null` in [digests] stands for raw input.
 *
 * No certificate extension provider knows the extension, so a decoded certificate holds it as an unknown extension
 * with its raw value. [JKSProvider] encodes and decodes that value itself.
 */
internal class JKSSupportedDigests(val digests: Set<Digest?>) {

    /** The extension, non-critical, ready to be put into a certificate. */
    fun toCertificateExtension(): CertificateExtension =
        CertificateExtension(
            JKSProvider.SUPPORTED_DIGESTS_EXTENSION_OID, critical = false,
            value = Signum.Der.encodeToByteArray(Asn1Representation(
                digests.map { it?.asn1?.toRepresentation() ?: rawInputAlgorithmIdentifier }
            ))
        )

    /**
     * ASN.1 schema:
     *
     * ```
     * SupportedDigests ::= SEQUENCE OF AlgorithmIdentifier
     * ```
     * One `AlgorithmIdentifier` per supported digest. Raw input is the `AlgorithmIdentifier`
     * [JKSProvider.RAW_INPUT_DIGEST_OID] without parameters.
     */
    @JvmInline
    @Serializable
    internal value class Asn1Representation(val digests: List<X509AlgorithmIdentifier>)

    companion object {
        private val rawInputAlgorithmIdentifier by lazy {
            X509AlgorithmIdentifier(JKSProvider.RAW_INPUT_DIGEST_OID, null)
        }

        /**
         * Decodes the extension from [extension].
         *
         * @throws at.asitplus.awesn1.Asn1Exception if its value is malformed
         */
        fun fromCertificateExtension(extension: CertificateExtension): JKSSupportedDigests {
            require(extension.oid == JKSProvider.SUPPORTED_DIGESTS_EXTENSION_OID) { "Not a supported-digests extension" }
            return JKSSupportedDigests(
                Signum.Der.decodeFromByteArray<Asn1Representation>(extension.asn1.toRepresentation().value).digests
                    .mapTo(LinkedHashSet()) { if (it == rawInputAlgorithmIdentifier) null else Digest.fromAsn1(it) }
            )
        }

        /** Decodes the extension of [certificate], or returns `null` if it has none. */
        fun fromCertificate(certificate: Certificate): JKSSupportedDigests? =
            certificate.tbsCertificate.extensions
                .firstOrNull { it.oid == JKSProvider.SUPPORTED_DIGESTS_EXTENSION_OID }
                ?.let(::fromCertificateExtension)
    }
}

/** The digests recorded in this certificate's supported-digests extension, or `null` if it has none. */
internal fun Certificate.jksSupportedDigests(): Set<Digest?>? = JKSSupportedDigests.fromCertificate(this)?.digests
