@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.indispensable.cosef

import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.CborLabel

/**
 * Common COSE header parameters for application-defined header models. Applications own their concrete
 * `@Serializable` header models and annotations. One model covers both buckets; [CoseHeaderWrapped] records which
 * parameters are unprotected.
 *
 * COSE has no required header parameter, so every parameter, [algorithm] included, defaults to `null` (absent).
 * Serializer descriptors alone do not establish the presence of a parameter.
 *
 * Member names follow `JwsHeader` of _Indispensable Josef_ where JOSE has the same concept. Serialization annotations
 * are documentation only and are not inherited: implementations must declare their own labels (see [Labels]) and
 * serializers.
 *
 * See [RFC 9052, Section 3.1](https://www.rfc-editor.org/rfc/rfc9052.html#section-3.1).
 */
interface CoseHeader {
    /** `alg`: the algorithm used for the security processing, from the IANA "COSE Algorithms" registry. */
    @CborLabel(Labels.ALGORITHM)
    val algorithm: CoseAlgorithm? get() = null

    /**
     * `crit`: labels of the protected header parameters that recipients must understand and process. It must be
     * protected and must not be empty (RFC 9052, Section 3.1); serialize it with [CriticalHeadersSerializer].
     * Typed decoding checks only that `crit` is protected, nonempty, unique and names present protected parameters.
     * It does not reject labels the application does not process: that check is the caller's.
     */
    @CborLabel(Labels.CRIT)
    val crit: List<CoseIdentifier>? get() = null

    /** `content type`: the content type of the payload, a media type or a CoAP content format. */
    @CborLabel(Labels.CONTENT_TYPE)
    val contentType: CoseContentType? get() = null

    /** `kid`: a key identifier, a hint for finding the key; not security-critical and not necessarily unique. */
    @CborLabel(Labels.KEY_ID)
    val keyId: ByteArray? get() = null

    /** `IV`: the full initialization vector. Mutually exclusive with [partialIv]. */
    @CborLabel(Labels.IV)
    val iv: ByteArray? get() = null

    /** `Partial IV`: the part of the initialization vector that changes with each message. Mutually exclusive with [iv]. */
    @CborLabel(Labels.PARTIAL_IV)
    val partialIv: ByteArray? get() = null

    /**
     * `x5chain`: DER-encoded X.509 certificates, end-entity certificate first (RFC 9360, Section 2). Serialize it with
     * [X5ChainSerializer], which writes a single certificate as a byte string. Decoding keeps the certificates as
     * bytes; [at.asitplus.signum.indispensable.pki.CertificateChain] parses them.
     */
    @CborLabel(Labels.CERTIFICATE_CHAIN)
    val certificateChain: List<ByteArray>? get() = null

    /**
     * `typ`: the type of the complete COSE object, as opposed to the payload's [contentType]. Like that one, it is a
     * media type or a CoAP content format ([RFC 9596, Section 2](https://www.rfc-editor.org/rfc/rfc9596.html#section-2)).
     */
    @CborLabel(Labels.TYPE)
    val type: CoseContentType? get() = null

    /** `x5t`: the hash of the end-entity certificate (RFC 9360, Section 2). */
    @CborLabel(Labels.CERTIFICATE_HASH)
    val certificateHash: CoseCertificateHash? get() = null

    /** `x5u`: a URI of the certificate chain (RFC 9360, Section 2). */
    @CborLabel(Labels.CERTIFICATE_URL)
    val certificateUrl: String? get() = null

    /** `CWT Claims`: CWT claims carried in the header (RFC 9597, Section 2). */
    @CborLabel(Labels.CWT_CLAIMS)
    val cwtClaims: CwtClaims? get() = null

    /**
     * Labels of the header parameters of [CoseHeader], from the IANA "COSE Header Parameters" registry, for use in
     * `@CborLabel` annotations of header models.
     */
    object Labels {
        /** `alg`, RFC 9052, Section 3.1. */
        const val ALGORITHM = 1L

        /** `crit`, RFC 9052, Section 3.1. */
        const val CRIT = 2L

        /** `content type`, RFC 9052, Section 3.1. */
        const val CONTENT_TYPE = 3L

        /** `kid`, RFC 9052, Section 3.1. */
        const val KEY_ID = 4L

        /** `IV`, RFC 9052, Section 3.1. */
        const val IV = 5L

        /** `Partial IV`, RFC 9052, Section 3.1. */
        const val PARTIAL_IV = 6L

        /** `CWT Claims`, RFC 9597, Section 2. */
        const val CWT_CLAIMS = 15L

        /** `typ`, RFC 9596, Section 2. */
        const val TYPE = 16L

        /** `x5chain`, RFC 9360, Section 2. */
        const val CERTIFICATE_CHAIN = 33L

        /** `x5t`, RFC 9360, Section 2. */
        const val CERTIFICATE_HASH = 34L

        /** `x5u`, RFC 9360, Section 2. */
        const val CERTIFICATE_URL = 35L
    }
}

/** The header without parameters. An empty protected bucket is emitted as h'' on creation. */
@Serializable
data object EmptyCoseHeader : CoseHeader

/**
 * The key identifier under its 3.x name: [CoseHeader.keyId]. An extension, not an interface member, so that a header
 * model cannot override it in place of [CoseHeader.keyId] (signing reads [CoseHeader.keyId] only).
 */
@Deprecated(
    "Renamed after JwsHeader.keyId",
    ReplaceWith("keyId")
)
val CoseHeader.kid: ByteArray? get() = keyId
