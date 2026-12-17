package at.asitplus.signum.supreme.os

import at.asitplus.awesn1.KnownOIDs
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.rsaEncryption
import at.asitplus.awesn1.rsaPSS
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateExtension
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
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

/**
 * The signature paddings an RSA key in a [JKSProvider] supports, recorded like [JKSSupportedDigests], in an extension of
 * its own ([JKSProvider.SUPPORTED_PADDINGS_EXTENSION_OID]).
 *
 * ASN.1 schema:
 *
 * ```
 * SupportedPaddings ::= SEQUENCE OF OBJECT IDENTIFIER
 * ```
 * PKCS#1 v1.5 is `rsaEncryption` and PSS is `id-RSASSA-PSS`
 * ([RFC 8017, Appendix A](https://www.rfc-editor.org/rfc/rfc8017.html#appendix-A)). Decoding skips other identifiers.
 */
internal class JKSSupportedPaddings(val paddings: Set<RsaAlgorithm.Padding>) {

    /** The extension, non-critical, ready to be put into a certificate. */
    fun toCertificateExtension(): CertificateExtension =
        CertificateExtension(
            JKSProvider.SUPPORTED_PADDINGS_EXTENSION_OID, critical = false,
            value = Signum.Der.encodeToByteArray(paddings.map { it.jksOid })
        )

    companion object {
        private val RsaAlgorithm.Padding.jksOid: ObjectIdentifier get() = when (this) {
            RsaAlgorithm.Padding.PKCS1 -> KnownOIDs.rsaEncryption
            RsaAlgorithm.Padding.PSS -> KnownOIDs.rsaPSS
        }

        /**
         * Decodes the extension of [certificate], or returns `null` if it has none.
         *
         * @throws at.asitplus.awesn1.Asn1Exception if its value is malformed
         */
        fun fromCertificate(certificate: Certificate): JKSSupportedPaddings? =
            certificate.tbsCertificate.extensions
                .firstOrNull { it.oid == JKSProvider.SUPPORTED_PADDINGS_EXTENSION_OID }
                ?.let { extension ->
                    val oids = Signum.Der.decodeFromByteArray<List<ObjectIdentifier>>(extension.asn1.toRepresentation().value)
                    JKSSupportedPaddings(oids.mapNotNullTo(LinkedHashSet()) { oid ->
                        RsaAlgorithm.Padding.entries.find { it.jksOid == oid }
                    })
                }
    }
}

/** The signature paddings recorded in this certificate's supported-paddings extension, or `null` if it has none. */
internal fun Certificate.jksSupportedPaddings(): Set<RsaAlgorithm.Padding>? = JKSSupportedPaddings.fromCertificate(this)?.paddings
