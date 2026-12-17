package at.asitplus.signum.indispensable.pki

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.ServiceLoader
import at.asitplus.awesn1.Asn1StructuralException
import at.asitplus.awesn1.allDistinctByOids
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm

/**
 * The meat of a Certification Request:
 * The structure that gets signed.
 *
 * @param subjectName list of subject distinguished names
 * @param publicKey nomen est omen
 * @param attributes Attribute order is retained but ignored by equality and hashing, which sort the attributes by type
 * and never put them into a hash-based collection: the hashes of decoded attributes are attacker-controlled, and a
 * hash-based set of colliding attributes costs one `equals` call per pair. Requests created without validation that
 * repeat an attribute type are not supported.
 */
class TbsCertificationRequest(
    val subjectName: Name,
    val publicKey: PublicKey,
    val attributes: List<CsrAttribute> = listOf(),
    validateAttributes: Boolean = true,
) : WithSourceRepresentation {

    override val sourceRepresentation = SourceRepresentationStorage()

    init {
        if (validateAttributes) {
            validateAttributes(attributes, allowExtensions = true)
        }
    }

    /** A CSR without attributes. */
    constructor(subjectName: Name, publicKey: PublicKey) : this(subjectName, publicKey, attributes = emptyList())

    /**
     * Convenience constructor for adding [CertificateExtension]`s` to a CSR in addition to generic attributes.
     *
     * @throws IllegalArgumentException if an empty extension list is provided
     */
    @Throws(IllegalArgumentException::class)
    constructor(
        subjectName: Name,
        publicKey: PublicKey,
        extensions: List<CertificateExtension>? = null,
        attributesWithoutExtensions: List<CsrAttribute>? = null,
    ) : this(
        subjectName = subjectName,
        publicKey = publicKey,
        attributes = mergeAttributesWithExtensions(attributesWithoutExtensions, extensions),
    )

    val attributesWithoutExtensions: List<CsrAttribute> by lazy { attributes.filterNot { it.oid == CsrAttribute.EXTENSION_REQUEST_OID } }

    @OptIn(SignumInternals::class)
    val extensions: List<CertificateExtension> by lazy {
        attributes.filter { it.oid == CsrAttribute.EXTENSION_REQUEST_OID }.let { extensionAttributes ->
            when (extensionAttributes.size) {
                0 -> emptyList()
                1 -> when (val attribute = extensionAttributes.single()) {
                    is ExtensionRequest -> attribute.extensions
                    // The shim carries the reason why no provider could interpret the attribute.
                    is ServiceLoader.UnknownShim -> throw attribute.lookupResult
                    else -> throw UnsupportedCryptoException(
                        "Cannot interpret the extensionRequest attribute in its source representation"
                    )
                }

                else -> throw Asn1StructuralException("Multiple extensionRequest attributes found")
            }
        }
    }

    /** [attributes] sorted by type, which makes their order canonical. */
    private val attributesByType: List<CsrAttribute> by lazy { attributes.sortedBy { it.oid } }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is TbsCertificationRequest) return false
        return subjectName == other.subjectName &&
                publicKey == other.publicKey &&
                attributesByType == other.attributesByType
    }

    override fun hashCode(): Int {
        var result = subjectName.hashCode()
        result = 31 * result + publicKey.hashCode()
        result = 31 * result + attributesByType.hashCode()
        return result
    }

    override fun toString(): String =
        "TbsCertificationRequest(subjectName=$subjectName, publicKey=$publicKey, attributes=$attributes)"

    companion object
}

/**
 * Very simple implementation of a PKCS#10 Certification Request.
 */
class CertificationRequest(
    val tbsCsr: TbsCertificationRequest,
    val signatureAlgorithm: SignatureAlgorithm,
    val signatureValue: AbstractSignature,
) : WithSourceRepresentation {

    override val sourceRepresentation = SourceRepresentationStorage()

    val publicKey get() = tbsCsr.publicKey
    val signature get() = signatureValue.withSignatureAlgorithm(signatureAlgorithm)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is CertificationRequest) return false
        return tbsCsr == other.tbsCsr &&
            Signature.signaturesEqual(signatureAlgorithm, signatureValue, other.signatureAlgorithm, other.signatureValue)
    }

    override fun hashCode(): Int {
        var result = tbsCsr.hashCode()
        result = 31 * result + signatureAlgorithm.cryptographicHashCode()
        return result
    }

    override fun toString(): String =
        "Pkcs10CertificationRequest(tbsCsr=$tbsCsr, signatureAlgorithm=$signatureAlgorithm, signatureValue=$signatureValue)"

    companion object
}

private fun validateAttributes(attributes: List<CsrAttribute>, allowExtensions: Boolean = false) {
    require(attributes.allDistinctByOids()) { "Multiple attributes with same OID found" }
    if (!allowExtensions) require(attributes.none { it.oid == CsrAttribute.EXTENSION_REQUEST_OID }) {
        "Certificate extension passed as part of regular attributes"
    }
}

private fun mergeAttributesWithExtensions(
    attributes: List<CsrAttribute>?,
    extensions: List<CertificateExtension>?,
): List<CsrAttribute> {
    attributes?.let(::validateAttributes)
    extensions?.let { require(it.isNotEmpty()) { "At least one extension is required" } }

    return mutableListOf<CsrAttribute>().apply {
        attributes?.let { addAll(it) }
        extensions?.let {
            add(ExtensionRequest(it))
        }
    }
}
