package at.asitplus.signum.indispensable.sign.mldsa

import at.asitplus.awesn1.Asn1BitString
import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Null
import at.asitplus.awesn1.Asn1OctetString
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.Pkcs8PrivateKeyInfo
import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.crypto.X509SignatureValue
import at.asitplus.catchingUnwrapped
import at.asitplus.io.UVarInt
import at.asitplus.io.UVarInt.Companion.varint
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.Asn1PrivateKeyFormatProvider
import at.asitplus.signum.indispensable.Asn1PublicKeyFormatProvider
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.SignatureFormatProvider
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.misc.BitLength
import at.asitplus.signum.indispensable.redactProviderFailure
import at.asitplus.signum.indispensable.sign.Asn1SignatureAlgorithmProvider
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * ML-DSA (FIPS 204) parameter sets, with their X.509 OIDs as per RFC 9881 and their did:key multicodecs.
 *
 * Signum supports ML-DSA-65 (NIST security category 3) and ML-DSA-87 (NIST security category 5), the parameter sets
 * that both Android Keystore (API 37+, KeyMint ≥ 5) and Apple CryptoKit (iOS 26+) offer.
 *
 * ML-DSA-44 is not supported. It is standardized in FIPS 204 and not known to be broken, but it targets NIST
 * security category 2, a security margin below what Signum targets. Its OID is unknown to Signum: ML-DSA-44 keys and
 * signatures decode like any other unsupported algorithm (as unknown keys, algorithms and signatures).
 */
@Serializable
enum class MlDsaParameterSet(
    val oid: ObjectIdentifier,
    /** JCA algorithm name of this parameter set (also the Android Keystore key algorithm name). */
    val jcaName: String,
    /** Length of the raw FIPS 204 public key encoding (FIPS 204 Section 4, Table 2). */
    val publicKeyLength: BitLength,
    /** Length of a signature (FIPS 204 Section 4, Table 2). */
    val signatureLength: BitLength,
    /** Length of the FIPS 204 private key encoding, the RFC 9881 `expandedKey` (FIPS 204 Section 4, Table 2). */
    val expandedPrivateKeyLength: BitLength,
    /** The multicodec code of this parameter set's public keys in `did:key` (`mldsa-65-pub`, `mldsa-87-pub`). */
    val didCodec: UVarInt,
) {
    @SerialName("ML-DSA-65")
    ML_DSA_65(
        ObjectIdentifier("2.16.840.1.101.3.4.3.18"), "ML-DSA-65",
        BitLength.fromBytes(1952), BitLength.fromBytes(3309), BitLength.fromBytes(4032), 0x1211u.varint,
    ),

    @SerialName("ML-DSA-87")
    ML_DSA_87(
        ObjectIdentifier("2.16.840.1.101.3.4.3.19"), "ML-DSA-87",
        BitLength.fromBytes(2592), BitLength.fromBytes(4627), BitLength.fromBytes(4896), 0x1212u.varint,
    );

    /** RFC 9881: the parameters field MUST be absent. */
    val algorithmIdentifier: X509AlgorithmIdentifier get() = X509AlgorithmIdentifier(oid, null)

    companion object {
        /** Finds the parameter set identified by an X.509 algorithm OID. */
        fun byOid(oid: ObjectIdentifier): MlDsaParameterSet? = entries.firstOrNull { it.oid == oid }

        /** Finds the parameter set by its case-insensitive JCA algorithm name. */
        fun byJcaName(name: String): MlDsaParameterSet? = entries.firstOrNull { it.jcaName.equals(name, ignoreCase = true) }

        /** Finds the parameter set by its `did:key` multicodec code. */
        fun byDidCodec(codec: UVarInt): MlDsaParameterSet? = entries.firstOrNull { it.didCodec == codec }
    }
}

/** Whether [size] bytes are exactly [length]. */
internal fun BitLength.matchesBytes(size: Int) = (bits % 8u == 0u) && (bytes == size.toUInt())

/** Pure ML-DSA (no pre-hashing, empty context) as used in X.509 (RFC 9881). Values compare by parameter set. */
class MlDsaSignatureAlgorithm internal constructor(val parameterSet: MlDsaParameterSet) : SignatureAlgorithm {
    override val sourceRepresentation = SourceRepresentationStorage()
    override fun equals(other: Any?) = other is MlDsaSignatureAlgorithm && parameterSet == other.parameterSet
    override fun hashCode() = parameterSet.hashCode()
    override fun toString() = "MlDsaSignatureAlgorithm(${parameterSet.jcaName})"

    companion object {
        /** Pure ML-DSA-65. */
        val ML_DSA_65 = MlDsaSignatureAlgorithm(MlDsaParameterSet.ML_DSA_65)

        /** Pure ML-DSA-87. */
        val ML_DSA_87 = MlDsaSignatureAlgorithm(MlDsaParameterSet.ML_DSA_87)

        /** Gets the signature algorithm preset for the parameter set. */
        operator fun get(parameterSet: MlDsaParameterSet) = when (parameterSet) {
            MlDsaParameterSet.ML_DSA_65 -> ML_DSA_65
            MlDsaParameterSet.ML_DSA_87 -> ML_DSA_87
        }
    }
}

/** An ML-DSA public key in its raw FIPS 204 encoding. */
class MlDsaPublicKey(val parameterSet: MlDsaParameterSet, rawBytes: ByteArray) : PublicKey {
    private val raw = rawBytes.copyOf()

    init {
        require(parameterSet.publicKeyLength.matchesBytes(raw.size)) {
            "${parameterSet.jcaName} public key must be ${parameterSet.publicKeyLength.bytes} bytes, got ${raw.size}"
        }
    }

    /** The raw FIPS 204 public key encoding (copy). */
    val rawBytes: ByteArray get() = raw.copyOf()

    /** The signature algorithm for this key's parameter set. */
    val signatureAlgorithm: MlDsaSignatureAlgorithm get() = MlDsaSignatureAlgorithm[parameterSet]

    override val sourceRepresentation = SourceRepresentationStorage()
    override val additionalProperties: MutableMap<String, String> = mutableMapOf()

    /** The multicodec of this key's parameter set (`mldsa-65-pub` or `mldsa-87-pub`). */
    override val didCodec: UVarInt get() = parameterSet.didCodec

    /** The raw FIPS 204 public key encoding, as the multicodec table prescribes for ML-DSA public keys. */
    override val didKeyBytes: ByteArray get() = rawBytes

    internal fun toSubjectPublicKeyInfo() = SubjectPublicKeyInfo(parameterSet.algorithmIdentifier, Asn1BitString(raw))

    override fun equals(other: Any?) =
        (this === other) || ((other is MlDsaPublicKey) && (parameterSet == other.parameterSet) && raw.contentEquals(other.raw))

    override fun hashCode() = 31 * parameterSet.hashCode() + raw.contentHashCode()
    override fun toString() = "MlDsaPublicKey(${parameterSet.jcaName}, ${raw.size} bytes)"
}

/** An ML-DSA signature (raw FIPS 204 encoding). */
class MlDsaSignature(rawBytes: ByteArray) : Signature {
    private val raw = rawBytes.copyOf()

    /** A copy of the raw FIPS 204 signature encoding. */
    val rawBytes: ByteArray get() = raw.copyOf()

    override val sourceRepresentation = SourceRepresentationStorage()
    /** The ASN.1 encoding, pretty-printed like other signatures; only the size if no ML-DSA format is installed. */
    override val humanReadableString: String
        get() = catchingUnwrapped { super.humanReadableString }.getOrElse { "MlDsaSignature(${raw.size} bytes)" }

    override fun equals(other: Any?) = (this === other) || ((other is MlDsaSignature) && raw.contentEquals(other.raw))
    override fun hashCode() = raw.contentHashCode()
    override fun toString() = humanReadableString
}

/**
 * RFC 9881 requires absent algorithm parameters. ASN.1 `NULL` is treated exactly like absent parameters when decoding,
 * for interoperability; any other value is rejected. Decoded values retain their source, so re-encoding reproduces the
 * received bytes, while newly constructed values encode absent parameters.
 */
private fun requireAbsentOrNullParameters(set: MlDsaParameterSet, parameters: Asn1Element?, what: String) {
    require(parameters == null || parameters == Asn1Null) {
        "${set.jcaName} $what must not carry algorithm parameters other than NULL (RFC 9881)"
    }
}

/**
 * Pure ASN.1 support for ML-DSA keys, algorithm identifiers and signatures (RFC 9881), and for `did:key`.
 * Declines everything that is not ML-DSA, and throws for malformed ML-DSA input.
 */
@OptIn(SignumInternals::class)
object MlDsaAsn1Provider :
    Asn1PublicKeyFormatProvider,
    Asn1PrivateKeyFormatProvider,
    Asn1SignatureAlgorithmProvider,
    SignatureFormatProvider {

    override val knownAlgorithms: Iterable<SignatureAlgorithm>
        get() = listOf(MlDsaSignatureAlgorithm.ML_DSA_65, MlDsaSignatureAlgorithm.ML_DSA_87)

    override fun encodeToAsn1(value: PublicKey): SubjectPublicKeyInfo? =
        (value as? MlDsaPublicKey)?.toSubjectPublicKeyInfo()

    override fun decodeFromAsn1(publicKeyInfo: SubjectPublicKeyInfo): PublicKey? {
        val set = MlDsaParameterSet.byOid(publicKeyInfo.algorithmOid) ?: return null
        requireAbsentOrNullParameters(set, publicKeyInfo.algorithmParameters, "SubjectPublicKeyInfo")
        val bits = publicKeyInfo.subjectPublicKey
        require(bits.numPaddingBits == 0) { "${set.jcaName} public key must not have padding bits" }
        return MlDsaPublicKey(set, bits.bitCarryingBytes)
    }

    /** Decodes `mldsa-65-pub` and `mldsa-87-pub` keys; declines other codecs and throws on a wrong key length. */
    override fun decodeFromDidKey(codec: UVarInt, keyBytes: ByteArray): PublicKey? {
        val set = MlDsaParameterSet.byDidCodec(codec) ?: return null
        return MlDsaPublicKey(set, keyBytes)
    }

    override fun encodeToAsn1(value: SignatureAlgorithm): X509AlgorithmIdentifier? =
        (value as? MlDsaSignatureAlgorithm)?.parameterSet?.algorithmIdentifier

    override fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier): SignatureAlgorithm? {
        val set = MlDsaParameterSet.byOid(algorithmIdentifier.oid) ?: return null
        requireAbsentOrNullParameters(set, algorithmIdentifier.parameters, "signature algorithm")
        return MlDsaSignatureAlgorithm(set)
    }

    override fun encodeToAsn1(value: Signature): X509SignatureValue? =
        (value as? MlDsaSignature)?.let { X509SignatureValue(it.rawBytes) }

    override fun parseSignature(signatureAlgorithm: SignatureAlgorithm, signature: X509SignatureValue): Signature? =
        if (signatureAlgorithm is MlDsaSignatureAlgorithm) signature.toMlDsaSignature(signatureAlgorithm.parameterSet) else null

    override fun parseSignature(x509Algorithm: X509AlgorithmIdentifier, signature: X509SignatureValue): Signature? {
        val set = MlDsaParameterSet.byOid(x509Algorithm.oid) ?: return null
        requireAbsentOrNullParameters(set, x509Algorithm.parameters, "signature algorithm")
        return signature.toMlDsaSignature(set)
    }

    private fun X509SignatureValue.toMlDsaSignature(set: MlDsaParameterSet): MlDsaSignature {
        val raw = rawBytes
        require(set.signatureLength.matchesBytes(raw.size)) {
            "${set.jcaName} signature must be ${set.signatureLength.bytes} bytes, got ${raw.size}"
        }
        return MlDsaSignature(raw)
    }

    override fun encodeToAsn1(value: PrivateKey): Pkcs8PrivateKeyInfo? {
        if (value !is MlDsaPrivateKey) return null
        val encoded = Signum.Der.encodeToByteArray(MlDsaPrivateKeyChoice.serializer(), MlDsaPrivateKeyChoice.of(value))
        return Pkcs8PrivateKeyInfo(value.parameterSet.algorithmIdentifier, Asn1OctetString(encoded))
    }

    override fun decodeFromAsn1(privateKeyInfo: Pkcs8PrivateKeyInfo): PrivateKey? {
        val set = MlDsaParameterSet.byOid(privateKeyInfo.algorithmOid) ?: return null
        requireAbsentOrNullParameters(set, privateKeyInfo.algorithmParameters, "private key")
        return redactProviderFailure("Malformed ${set.jcaName} private key") {
            Signum.Der.decodeFromByteArray(MlDsaPrivateKeyChoice.serializer(), privateKeyInfo.privateKey.content)
                .toPrivateKey(set)
        }
    }
}
