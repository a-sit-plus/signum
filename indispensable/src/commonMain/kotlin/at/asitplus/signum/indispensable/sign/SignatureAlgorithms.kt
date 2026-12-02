package at.asitplus.signum.indispensable.sign

import at.asitplus.awesn1.*
import at.asitplus.awesn1.crypto.RsaParams
import at.asitplus.awesn1.crypto.RsaPkcs1PaddingParams
import at.asitplus.awesn1.crypto.RsaSsaPssParams
import at.asitplus.awesn1.crypto.RsaSsaPssParams.Companion.DEFAULT_TRAILER_FIELD
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.signum.Enumeration
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.digest.Digest

/** An ECDSA signature algorithm, with an optional [digest] and an optional required curve. */
class EcdsaAlgorithm(
    /** The digest to apply to the data, or `null` to directly process the raw data. */
    val digest: Digest?,
    /** Whether this algorithm specifies a particular curve to use, or `null` for any curve. */
    val requiredCurve: ECCurve? = null,
) : SignatureAlgorithm {

    /** Whether this algorithm permits [curve], comparing any requested curve by object identity. */
    fun matchesRequiredCurve(curve: ECCurve): Boolean = requiredCurve == null || requiredCurve === curve

    override val sourceRepresentation = SourceRepresentationStorage()

    override val preHashedSignatureFormat get() = digest

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is EcdsaAlgorithm) return false
        // Curves are compared by identity, consistent with [matchesRequiredCurve]: algorithms on distinct but
        // structurally equal curve instances accept different keys and must therefore not be merged.
        return (digest == other.digest) && (requiredCurve === other.requiredCurve)
    }

    // Identity-equal curves always share a hash code, so this stays consistent with [equals].
    override fun hashCode() = (31 * digest.hashCode()) + requiredCurve.hashCode()

    /**
     * Whether [other] is ECDSA with the same [digest], irrespective of [requiredCurve].
     *
     * A required curve restricts which keys an identifier admits (as JOSE's `ES256` or COSE's `ESP256` do). X.509
     * identifies ECDSA by its digest only, and the signature operation itself is the same.
     */
    override fun equalsCryptographically(other: SignatureAlgorithm): Boolean =
        other is EcdsaAlgorithm && digest == other.digest

    override fun cryptographicHashCode() = 31 * digest.hashCode() + EcdsaAlgorithm::class.hashCode()

    companion object : Enumeration<EcdsaAlgorithm> {
        /** View of [SignatureAlgorithm.entries]: all currently known ECDSA algorithms. */
        override val entries: Set<EcdsaAlgorithm>
            get() = SignatureAlgorithm.entries.filterIsInstanceTo(LinkedHashSet())

        val withSHA256 = EcdsaAlgorithm(Digest.SHA256)
        val withSHA384 = EcdsaAlgorithm(Digest.SHA384)
        val withSHA512 = EcdsaAlgorithm(Digest.SHA512)

    }
}

/** An RSA signature algorithm, defined by its [parameters]. */
class RsaAlgorithm(
    val parameters: Parameters<*>,
) : SignatureAlgorithm {

    override val sourceRepresentation = SourceRepresentationStorage()

    /**
     * Convenience Ctor to use defaults aside digest
     */
    constructor(padding: Padding, digest: Digest) : this(Parameters(padding, digest))

    /** The digest to apply to the data. */
    val digest get() = parameters.digest
    override val preHashedSignatureFormat get() = digest

    /** minimum key size, in full bytes, for these RSA parameters */
    val minimumKeySize get(): Int = when (val params = parameters) {
        is Parameters.Pkcs1Padded -> {
            11 + Asn1.Sequence {
                /**
                 * RFC 8017 Page 71:
                 *  -- Exception: When formatting the DigestInfoValue in EMSA-PKCS1-v1_5
                 *  -- (see Section 9.2), the parameters field associated with id-sha1,
                 *  -- id-sha224, id-sha256, id-sha384, id-sha512, id-sha512-224, and
                 *  -- id-sha512-256 SHALL have a value of type NULL.  This is to
                 *  -- maintain compatibility with existing implementations and with the
                 *  -- numeric information values already published for EMSA-PKCS1-v1_5,
                 *  -- which are also reflected in IEEE 1363a.
                 */
                +(params.digest.asn1.toRepresentation().let {
                    val exceptions = sequenceOf(
                        KnownOIDs.sha1, KnownOIDs.sha_224, KnownOIDs.sha_256, KnownOIDs.sha_384,
                        KnownOIDs.sha_512 /* TODO: sha512-224, sha512-256 */)
                    if (it.parameters == null && exceptions.contains(it.oid))
                        X509AlgorithmIdentifier(it.oid, Asn1Null)
                    else it
                })
                +Asn1OctetString(ByteArray(params.digest.outputLength.bytes.toInt()))
            }.overallLength
        }
        is Parameters.PssPadded -> {
            params.digest.outputLength.bytes.toInt() + params.saltLength.toInt() + 1 + params.trailerField
        }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RsaAlgorithm) return false
        return (parameters == other.parameters)
    }

    override fun hashCode() = parameters.hashCode()

    enum class Padding {
        PKCS1,
        PSS
    }

    companion object : Enumeration<RsaAlgorithm> {
        val withSHA256andPKCS1Padding = RsaAlgorithm(Parameters.Pkcs1Padded(Digest.SHA256))
        val withSHA384andPKCS1Padding = RsaAlgorithm(Parameters.Pkcs1Padded(Digest.SHA384))
        val withSHA512andPKCS1Padding = RsaAlgorithm(Parameters.Pkcs1Padded(Digest.SHA512))
        val withSHA256andPSSPadding = RsaAlgorithm(Parameters.PssPadded(Digest.SHA256))
        val withSHA384andPSSPadding = RsaAlgorithm(Parameters.PssPadded(Digest.SHA384))
        val withSHA512andPSSPadding = RsaAlgorithm(Parameters.PssPadded(Digest.SHA512))
        /** View of [SignatureAlgorithm.entries]: all currently known RSA algorithms. */
        override val entries: Set<RsaAlgorithm>
            get() = SignatureAlgorithm.entries.filterIsInstanceTo(LinkedHashSet())

    }

    sealed interface Parameters<out T : RsaParams> : WithSourceRepresentation {

        val type: Padding
        val digest: Digest

        class Pkcs1Padded(override val digest: Digest) :
            Parameters<RsaPkcs1PaddingParams> //TODO: do we want to keep cursed encodings? I don't think so in this case, because re-encoding a cursed encoding will only ever be part of a larger structure that already has it
        {
            override val sourceRepresentation = SourceRepresentationStorage()
            override val type: Padding get() = Padding.PKCS1
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is Pkcs1Padded) return false
                return digest == other.digest
            }

            override fun hashCode(): Int =
                digest.hashCode()

            companion object {
                val SHA1 = Pkcs1Padded(Digest.SHA1)
                val SHA256 = Pkcs1Padded(Digest.SHA256)
                val SHA384 = Pkcs1Padded(Digest.SHA384)
                val SHA512 = Pkcs1Padded(Digest.SHA512)

                val entries = setOf(SHA1, SHA256, SHA384, SHA512)
            }
        }

        class PssPadded(
            override val digest: Digest,
            val mgfAlgorithm: MaskGenerationFunction = MaskGenerationFunction.Pkcs1Mgf1(digest),
            val saltLength: UInt = digest.outputLength.bytes,
            val trailerField: Int = DEFAULT_TRAILER_FIELD,
        ) : Parameters<RsaSsaPssParams> {
            override val sourceRepresentation = SourceRepresentationStorage()

            override val type: Padding get() = Padding.PSS

            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is PssPadded) return false
                return digest == other.digest &&
                        mgfAlgorithm == other.mgfAlgorithm &&
                        saltLength == other.saltLength &&
                        trailerField == other.trailerField
            }

            override fun hashCode(): Int {
                var result = digest.hashCode()
                result = 31 * result + mgfAlgorithm.hashCode()
                result = 31 * result + saltLength.hashCode()
                result = 31 * result + trailerField
                return result
            }

            sealed class MaskGenerationFunction(val oid: ObjectIdentifier) : WithSourceRepresentation {
                override val sourceRepresentation = SourceRepresentationStorage()
                data class Pkcs1Mgf1(val digest: Digest = Digest.SHA1) : MaskGenerationFunction(oid) {
                    companion object {
                        val oid: ObjectIdentifier = ObjectIdentifier("1.2.840.113549.1.1.8")
                    }
                }

                companion object
            }

            companion object {
                val DEFAULT_SHA256 = PssPadded(digest = Digest.SHA256)
                val DEFAULT_SHA384 = PssPadded(digest = Digest.SHA384)
                val DEFAULT_SHA512 = PssPadded(digest = Digest.SHA512)
            }
        }

        companion object {

            operator fun invoke(padding: Padding, digest: Digest) = when (padding) {
                Padding.PSS -> PssPadded(digest = digest)
                Padding.PKCS1 -> Pkcs1Padded(digest = digest)
            }

            val entries by lazy {
                Pkcs1Padded.entries + setOf(
                    PssPadded.DEFAULT_SHA512,
                    PssPadded.DEFAULT_SHA256,
                    PssPadded.DEFAULT_SHA384
                )
            }
        }
    }

}

/** Built-in [Asn1SignatureAlgorithmProvider] for ECDSA and RSA with SHA-2 digests. */
/**
 * Built-in [Asn1SignatureAlgorithmProvider] for ECDSA and RSA (PKCS #1 v1.5 and PSS). Declines unknown OIDs; a known OID
 * with malformed parameters throws [at.asitplus.signum.MalformedEncodingException].
 */
@OptIn(SignumInternals::class)
object IndispensableAsn1SignatureAlgorithmProvider : Asn1SignatureAlgorithmProvider {
    override val knownAlgorithms: Iterable<SignatureAlgorithm>
        get() = listOf(
            EcdsaAlgorithm.withSHA256, EcdsaAlgorithm.withSHA384, EcdsaAlgorithm.withSHA512,
            RsaAlgorithm.withSHA256andPKCS1Padding, RsaAlgorithm.withSHA384andPKCS1Padding, RsaAlgorithm.withSHA512andPKCS1Padding,
            RsaAlgorithm.withSHA256andPSSPadding, RsaAlgorithm.withSHA384andPSSPadding, RsaAlgorithm.withSHA512andPSSPadding,
        )

    override fun encodeToAsn1(value: SignatureAlgorithm): X509AlgorithmIdentifier? = when (value) {
        is EcdsaAlgorithm -> value.asn1.toRepresentation()
        is RsaAlgorithm -> value.asn1.toRepresentation()
        else -> null
    }

    override fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier): SignatureAlgorithm? = when (algorithmIdentifier.oid) {
        KnownOIDs.ecdsaWithSHA1,
        KnownOIDs.ecdsaWithSHA256,
        KnownOIDs.ecdsaWithSHA384,
        KnownOIDs.ecdsaWithSHA512 -> declineOnMalformedPublicEncoding("ECDSA algorithm identifier") { EcdsaAlgorithm.fromAsn1(algorithmIdentifier) }

        KnownOIDs.sha1WithRSAEncryption,
        KnownOIDs.sha256WithRSAEncryption,
        KnownOIDs.sha384WithRSAEncryption,
        KnownOIDs.sha512WithRSAEncryption,
        KnownOIDs.rsaPSS -> declineOnMalformedPublicEncoding("RSA algorithm identifier") { RsaAlgorithm.fromAsn1(algorithmIdentifier) }

        else -> null
    }
}
