package at.asitplus.signum.indispensable.sign.mldsa

import at.asitplus.awesn1.Asn1BitString
import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Null
import at.asitplus.awesn1.Asn1OctetString
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.TagClass
import at.asitplus.awesn1.crypto.Pkcs8PrivateKeyInfo
import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.crypto.X509SignatureValue
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.encoding.parse
import at.asitplus.catchingUnwrapped
import at.asitplus.io.UVarInt
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.Asn1PrivateKeyFormatProvider
import at.asitplus.signum.indispensable.Asn1PublicKeyFormatProvider
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.SignatureFormatProvider
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.redactProviderFailure
import at.asitplus.signum.indispensable.sign.Asn1SignatureAlgorithmProvider
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * ML-DSA (FIPS 204) parameter sets, with their X.509 OIDs as per RFC 9881.
 *
 * Only the parameter sets that the smartphone platforms offer are supported: Android Keystore (API 37+, KeyMint ≥ 5)
 * and Apple CryptoKit (iOS 26+) both have ML-DSA-65 and ML-DSA-87. ML-DSA-44 is deliberately not supported; keys and
 * signatures using it are not recognized.
 */
@Serializable
enum class MlDsaParameterSet(
    val oid: ObjectIdentifier,
    /** JCA algorithm name of this parameter set (also the Android Keystore key algorithm name). */
    val jcaName: String,
    /** Length of the raw FIPS 204 public key encoding in bytes. */
    val publicKeySize: Int,
    /** Length of a signature in bytes. */
    val signatureSize: Int,
    /** Length of the FIPS 204 private key encoding (the RFC 9881 `expandedKey`) in bytes. */
    val expandedPrivateKeySize: Int,
) {
    @SerialName("ML-DSA-65")
    ML_DSA_65(ObjectIdentifier("2.16.840.1.101.3.4.3.18"), "ML-DSA-65", 1952, 3309, 4032),

    @SerialName("ML-DSA-87")
    ML_DSA_87(ObjectIdentifier("2.16.840.1.101.3.4.3.19"), "ML-DSA-87", 2592, 4627, 4896);

    /** RFC 9881: the parameters field MUST be absent. */
    val algorithmIdentifier: X509AlgorithmIdentifier get() = X509AlgorithmIdentifier(oid, null)

    companion object {
        /** Finds the parameter set identified by an X.509 algorithm OID. */
        fun byOid(oid: ObjectIdentifier): MlDsaParameterSet? = entries.firstOrNull { it.oid == oid }

        /** Finds the parameter set by its case-insensitive JCA algorithm name. */
        fun byJcaName(name: String): MlDsaParameterSet? = entries.firstOrNull { it.jcaName.equals(name, ignoreCase = true) }
    }
}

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
        require(raw.size == parameterSet.publicKeySize) {
            "${parameterSet.jcaName} public key must be ${parameterSet.publicKeySize} bytes, got ${raw.size}"
        }
    }

    /** The raw FIPS 204 public key encoding (copy). */
    val rawBytes: ByteArray get() = raw.copyOf()

    /** The signature algorithm for this key's parameter set. */
    val signatureAlgorithm: MlDsaSignatureAlgorithm get() = MlDsaSignatureAlgorithm[parameterSet]

    override val sourceRepresentation = SourceRepresentationStorage()
    override val additionalProperties: MutableMap<String, String> = mutableMapOf()
    override val didCodec: UVarInt get() = throw UnsupportedOperationException("DID encoding of ML-DSA keys is not supported")
    override val didKeyBytes: ByteArray get() = throw UnsupportedOperationException("DID encoding of ML-DSA keys is not supported")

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
 * Pure ASN.1 support for ML-DSA keys, algorithm identifiers and signatures (RFC 9881).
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
        require(publicKeyInfo.algorithmParameters == null) { "${set.jcaName} SubjectPublicKeyInfo must not carry parameters (RFC 9881)" }
        val bits = publicKeyInfo.subjectPublicKey
        require(bits.numPaddingBits == 0) { "${set.jcaName} public key must not have padding bits" }
        return MlDsaPublicKey(set, bits.bitCarryingBytes)
    }

    override fun decodeFromDidKey(codec: UVarInt, keyBytes: ByteArray): PublicKey? = null

    override fun encodeToAsn1(value: SignatureAlgorithm): X509AlgorithmIdentifier? =
        (value as? MlDsaSignatureAlgorithm)?.parameterSet?.algorithmIdentifier

    override fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier): SignatureAlgorithm? {
        val set = MlDsaParameterSet.byOid(algorithmIdentifier.oid) ?: return null
        requireSignatureParameters(set, algorithmIdentifier)
        return MlDsaSignatureAlgorithm(set)
    }

    /** RFC 9881 requires absent parameters. Accept explicit NULL when received, for interoperability. */
    private fun requireSignatureParameters(set: MlDsaParameterSet, algorithmIdentifier: X509AlgorithmIdentifier) {
        val parameters = algorithmIdentifier.parameters
        require(parameters == null || parameters == Asn1Null) { "Unexpected ${set.jcaName} signature algorithm parameters" }
    }

    override fun encodeToAsn1(value: Signature): X509SignatureValue? =
        (value as? MlDsaSignature)?.let { X509SignatureValue(it.rawBytes) }

    override fun parseSignature(signatureAlgorithm: SignatureAlgorithm, signature: X509SignatureValue): Signature? =
        if (signatureAlgorithm is MlDsaSignatureAlgorithm) signature.toMlDsaSignature(signatureAlgorithm.parameterSet) else null

    override fun parseSignature(x509Algorithm: X509AlgorithmIdentifier, signature: X509SignatureValue): Signature? {
        val set = MlDsaParameterSet.byOid(x509Algorithm.oid) ?: return null
        requireSignatureParameters(set, x509Algorithm)
        return signature.toMlDsaSignature(set)
    }

    private fun X509SignatureValue.toMlDsaSignature(set: MlDsaParameterSet): MlDsaSignature {
        val raw = rawBytes
        require(raw.size == set.signatureSize) { "${set.jcaName} signature must be ${set.signatureSize} bytes, got ${raw.size}" }
        return MlDsaSignature(raw)
    }

    override fun encodeToAsn1(value: PrivateKey): Pkcs8PrivateKeyInfo? {
        if (value !is MlDsaPrivateKey) return null
        return Pkcs8PrivateKeyInfo(value.parameterSet.algorithmIdentifier, Asn1OctetString(value.encodePrivateKeyChoice().derEncoded))
    }

    override fun decodeFromAsn1(privateKeyInfo: Pkcs8PrivateKeyInfo): PrivateKey? {
        val set = MlDsaParameterSet.byOid(privateKeyInfo.algorithmOid) ?: return null
        require(privateKeyInfo.algorithmParameters == null) { "${set.jcaName} private key must not carry parameters (RFC 9881)" }
        return redactProviderFailure("Malformed ${set.jcaName} private key") {
            decodePrivateKeyChoice(set, privateKeyInfo.privateKey.content)
        }
    }

    /*
     * RFC 9881 Section 6:
     * ML-DSA-xx-PrivateKey ::= CHOICE {
     *   seed [0] OCTET STRING (SIZE (32)),
     *   expandedKey OCTET STRING,
     *   both SEQUENCE { seed OCTET STRING (SIZE (32)), expandedKey OCTET STRING } }
     * The module uses implicit tags, so `seed` is a context-specific primitive.
     */
    private val SEED_TAG = Asn1Element.Tag(0uL, constructed = false, tagClass = TagClass.CONTEXT_SPECIFIC)

    private fun MlDsaPrivateKey.encodePrivateKeyChoice(): Asn1Element {
        val seed = seed
        val expandedKey = expandedKey
        return when {
            seed != null && expandedKey != null -> Asn1.Sequence {
                +Asn1Primitive(Asn1Element.Tag.OCTET_STRING, seed)
                +Asn1Primitive(Asn1Element.Tag.OCTET_STRING, expandedKey)
            }
            seed != null -> Asn1Primitive(SEED_TAG, seed)
            else -> Asn1Primitive(Asn1Element.Tag.OCTET_STRING, checkNotNull(expandedKey))
        }
    }

    private fun decodePrivateKeyChoice(set: MlDsaParameterSet, encoded: ByteArray): MlDsaPrivateKey.WithoutPublicKey {
        val element = Asn1Element.parse(encoded)
        return when (element.tag) {
            SEED_TAG -> MlDsaPrivateKey.WithoutPublicKey(set, element.asPrimitive().content, null)
            Asn1Element.Tag.OCTET_STRING -> MlDsaPrivateKey.WithoutPublicKey(set, null, element.asPrimitive().content)
            Asn1Element.Tag.SEQUENCE -> {
                val children = element.asSequence().children
                require(children.size == 2 && children.all { it.tag == Asn1Element.Tag.OCTET_STRING }) {
                    "Malformed ML-DSA private key"
                }
                MlDsaPrivateKey.WithoutPublicKey(set, children[0].asPrimitive().content, children[1].asPrimitive().content)
            }
            else -> throw IllegalArgumentException("Unknown ML-DSA private key form")
        }
    }
}
