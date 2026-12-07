package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.cosef.io.Base16Strict
import at.asitplus.signum.indispensable.cosef.io.FirstOf
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.cosef.io.decodeElementFirstOf
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCode
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaPublicKey
import at.asitplus.signum.indispensable.symmetric.*
import at.asitplus.signum.internals.sha256
import io.matthewnelson.encoding.core.Decoder.Companion.decodeToByteArray
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.*
import kotlinx.serialization.builtins.ArraySerializer
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.cbor.ByteString
import kotlinx.serialization.cbor.CborLabel
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.CompositeDecoder
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.encoding.decodeStructure

/**
 * COSE public key as per [RFC 8152](https://www.rfc-editor.org/rfc/rfc8152.html#page-33).
 * Since this is used as part of a COSE-specific DTO, every property is nullable
 *
 * Deserializing involves guess-work since the COSE specification uses overlapping [CborLabel]s for compressed and
 * uncompressed EC keys and generally overlapping labels for various params regardless of key type.
 *
 * [RFC 8152](https://www.rfc-editor.org/rfc/rfc8152.html#page-33) really is a marvel in its own right:
 * Rarely a spec comes a long that highlights the harder bounds of any natural language quite like it, as written forms
 * of human communication lack the fluid semantics required to truly capture the unique challenges of parsing COSE keys
 * and the lack of any redeeming qualities of the design decisions embodied by RFC 8152.
 *
 * See [serialize] and [deserialize] for details.
 *
 */
@OptIn(ExperimentalSerializationApi::class)
@Serializable(with = CoseKeySerializer::class)
data class CoseKey(
    val type: CoseKeyType,
    val keyId: ByteArray? = null,
    val algorithm: CoseAlgorithm? = null,
    val operations: Array<CoseKeyOperation>? = null,
    val baseIv: ByteArray? = null,
    val keyParams: CoseKeyParams?,
) : SpecializedPublicKey, SpecializedSymmetricKey {
    override fun toString(): String {
        return "CoseKey(type=$type," +
                " keyId=${keyId?.encodeToString(Base16Strict)}," +
                " algorithm=$algorithm," +
                " operations=${operations?.contentToString()}," +
                " baseIv=${baseIv?.encodeToString(Base16Strict)}," +
                keyParams.toString()
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as CoseKey

        if (type != other.type) return false
        if (keyId != null) {
            if (other.keyId == null) return false
            if (!keyId.contentEquals(other.keyId)) return false
        } else if (other.keyId != null) return false
        if (algorithm != other.algorithm) return false
        if (operations != null) {
            if (other.operations == null) return false
            if (!operations.contentEquals(other.operations)) return false
        } else if (other.operations != null) return false
        if (baseIv != null) {
            if (other.baseIv == null) return false
            if (!baseIv.contentEquals(other.baseIv)) return false
        } else if (other.baseIv != null) return false
        if (keyParams != other.keyParams) return false

        return true
    }

    override fun hashCode(): Int {
        var result = type.hashCode()
        result = 31 * result + (keyId?.contentHashCode() ?: 0)
        result = 31 * result + (algorithm?.hashCode() ?: 0)
        result = 31 * result + (operations?.contentHashCode() ?: 0)
        result = 31 * result + (baseIv?.contentHashCode() ?: 0)
        result = 31 * result + keyParams.hashCode()
        return result
    }

    /**
     * The public key of this COSE key, decoded by the registered [CosePublicKeyFormatProvider]s. The result retains
     * this COSE key as its source representation, so [PublicKey.coseKey] returns it unchanged, and carries its `kid`
     * as [coseKid].
     *
     * @throws UnsupportedCryptoException if no provider decodes this key. A malformed key of a supported kind (e.g. an
     * EC2 key without `x`) is reported the same way, with the provider's exception as diagnostic.
     */
    override fun toPublicKey(): PublicKey = decodeCosePublicKey(this)

    /**
     * A copy of this key with the required parameters only, as the COSE Key Thumbprint hashes them
     * ([RFC 9679 Section 4](https://www.rfc-editor.org/rfc/rfc9679#section-4)): `kty` and the key parameters, plus
     * `alg` for AKP keys ([RFC 9964 Section 6](https://www.rfc-editor.org/rfc/rfc9964#section-6)). An EC2 key with a
     * compressed point is decompressed, as RFC 9679 Section 4.2 requires.
     *
     * @throws IllegalArgumentException if a required parameter is missing
     */
    @Throws(Throwable::class)
    fun toMinimalCoseKey(): CoseKey = when (type) {
        CoseKeyType.EC2 -> {
            val params = keyParams as? CoseKeyParams.EcKeyParams<*>
                ?: throw IllegalArgumentException("An EC2 key requires EC key parameters")
            val uncompressed = when (params) {
                is CoseKeyParams.EcYByteArrayParams -> params
                is CoseKeyParams.EcYBoolParams -> (params.toPublicKey() as EcdsaPublicKey).let {
                    CoseKeyParams.EcYByteArrayParams(curve = params.curve, x = it.xBytes, y = it.yBytes)
                }
                else -> throw IllegalArgumentException("Unsupported EC key parameters ${params::class.simpleName}")
            }
            CoseKey(
                type = CoseKeyType.EC2,
                keyParams = CoseKeyParams.EcYByteArrayParams(
                    curve = requireNotNull(uncompressed.curve) { "An EC2 key requires crv" },
                    x = requireNotNull(uncompressed.x) { "An EC2 key requires x" },
                    y = requireNotNull(uncompressed.y) { "An EC2 key requires y" },
                )
            )
        }

        CoseKeyType.RSA -> {
            val params = keyParams as? CoseKeyParams.RsaParams
                ?: throw IllegalArgumentException("An RSA key requires RSA key parameters")
            CoseKey(
                type = CoseKeyType.RSA,
                keyParams = CoseKeyParams.RsaParams(
                    n = requireNotNull(params.n) { "An RSA key requires n" },
                    e = requireNotNull(params.e) { "An RSA key requires e" },
                )
            )
        }

        CoseKeyType.SYMMETRIC -> CoseKey(
            type = CoseKeyType.SYMMETRIC,
            keyParams = keyParams as? CoseKeyParams.SymmKeyParams
                ?: throw IllegalArgumentException("A symmetric key requires k")
        )

        CoseKeyType.AKP -> CoseKey(
            type = CoseKeyType.AKP,
            algorithm = requireNotNull(algorithm) { "An AKP key requires alg" },
            keyParams = keyParams as? CoseKeyParams.AkpParams
                ?: throw IllegalArgumentException("An AKP key requires pub")
        )

        else -> throw IllegalArgumentException("No required parameters are defined for key type $type")
    }

    /**
     * The SHA-256 COSE Key Thumbprint of this key ([RFC 9679 Section 3](https://www.rfc-editor.org/rfc/rfc9679#section-3)):
     * the hash of the deterministically encoded [toMinimalCoseKey]. Use it as a `kid` or as the `ckt` member of a CWT
     * confirmation claim (RFC 9679 Section 5.6).
     *
     * @throws IllegalArgumentException if a required parameter is missing, or the key type defines none
     */
    @Throws(Throwable::class)
    fun coseKeyThumbprint(): ByteArray = coseCompliantSerializer.encodeToByteArray(toMinimalCoseKey()).sha256()

    /**
     * The SHA-256 COSE Key Thumbprint of this key as a URI
     * ([RFC 9679 Section 5.7](https://www.rfc-editor.org/rfc/rfc9679#section-5.7)):
     * `urn:ietf:params:oauth:ckt:sha-256:` followed by the base64url-encoded [coseKeyThumbprint].
     *
     * @throws IllegalArgumentException if a required parameter is missing, or the key type defines none
     */
    @Throws(Throwable::class)
    fun coseKeyThumbprintUri(): String =
        "urn:ietf:params:oauth:ckt:sha-256:" + coseKeyThumbprint().encodeToString(Base64UrlStrict)


    @Deprecated(
        "Use coseCompliantSerializer directly; to be removed in the next release",
        ReplaceWith("coseCompliantSerializer.encodeToByteArray(this)", "at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer", "kotlinx.serialization.encodeToByteArray")
    )
    fun serialize() = coseCompliantSerializer.encodeToByteArray(this)

    /**
     * Contains convenience functions
     */
    companion object {

        @Deprecated(
            "Use coseCompliantSerializer directly; to be removed in the next release",
            ReplaceWith("coseCompliantSerializer.decodeFromByteArray<CoseKey>(it)", "at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer", "kotlinx.serialization.decodeFromByteArray")
        )
        @Throws(Throwable::class)
        fun deserialize(it: ByteArray) =
            coseCompliantSerializer.decodeFromByteArray<CoseKey>(it)

        /** The COSE key of the public key in the DID [input]. */
        @Throws(Throwable::class)
        fun fromDid(input: String): CoseKey =
            PublicKey.fromDid(input).coseKey

        /** The COSE key of the EC public key with the coordinates [x] and [y] on [curve]. */
        @Throws(Throwable::class)
        fun fromCoordinates(
            curve: CoseEllipticCurve,
            x: ByteArray,
            y: ByteArray,
        ): CoseKey =
            EcdsaPublicKey.fromUncompressed(curve.toEcCurve(), x, y).coseKey

        fun forMacKey(
            algorithm: MessageAuthenticationCode,
            keyBytes: ByteArray,
            keyId: ByteArray?,
            vararg includedOps: CoseKeyOperation
        ) = CoseKey(
            CoseKeyType.SYMMETRIC,
            keyId = keyId,
            algorithm = algorithm.toCoseAlgorithm(),
            keyParams = CoseKeyParams.SymmKeyParams(keyBytes),
            operations = includedOps.let { if (it.isEmpty()) null else it.asList().toTypedArray() },
        )

    }

    /**
     * Tries to transform this CoseKey into a corresponding [SymmetricKey]
     */
    override fun toSymmetricKey(): SymmetricKey<*> {
        require(algorithm is CoseAlgorithm.SymmetricEncryption) { "Not a symmetric algorithm" }
        require(keyParams is CoseKeyParams.SymmKeyParams) { "No symmetric key bytes present" }
        val alg = algorithm.algorithm
        require(alg.isAuthenticated() && alg.isIntegrated())
        return alg.keyFrom(keyParams.k)
    }
}


/**
 * Creates a CoseKey matching, if the key's [SymmetricKey.algorithm] has a COSE mapping.
 */
@Throws(Throwable::class)
fun SymmetricKey<*>.toCoseKey(
    baseIv: ByteArray? = null,
    keyId: ByteArray? = this.coseKid,
    vararg includedOps: CoseKeyOperation
): CoseKey {
    val alg = algorithm.toCoseAlgorithm()
    require(!hasDedicatedMacKey()) //we don't support anything else

    return CoseKey(
        CoseKeyType.SYMMETRIC,
        keyId = keyId,
        algorithm = alg,
        operations = includedOps.let { if (it.isEmpty()) null else it.asList().toTypedArray() },
        baseIv = baseIv,
        keyParams = @OptIn(SecretExposure::class) CoseKeyParams.SymmKeyParams(secretKey)
    )
}


/**
 * Converts a [PublicKey] to a [CoseKey]: [coseKey], with [keyId] as `kid` and [algorithm] as `alg`.
 * If [algorithm] is not set, the key keeps the `alg` of [coseKey] (if any); without one, it can be used for any
 * algorithm of its key type (RFC 9052 Section 7.1).
 *
 * @throws IllegalArgumentException if [algorithm] does not fit the key: it differs from an `alg` the key already has
 * (such as the `alg` of an AKP key), or it is no ECDSA algorithm for an EC2 key or no RSA algorithm for an RSA key
 * @throws UnsupportedCryptoException if no [CosePublicKeyFormatProvider] encodes this key
 */
@Deprecated(
    "Use the COSE key representation coseKey, which retains the COSE key a key was decoded from; set kid and alg with copy",
    ReplaceWith("coseKey.copy(algorithm = algorithm, keyId = keyId)", "at.asitplus.signum.indispensable.cosef.coseKey")
)
@Throws(Throwable::class)
fun PublicKey.toCoseKey(
    algorithm: CoseAlgorithm.Signature? = null,
    keyId: ByteArray? = this.coseKid
): CoseKey {
    val key = coseKey
    val existing = key.algorithm
    if (algorithm != null) {
        val fits = when {
            existing != null -> existing.coseValue == algorithm.coseValue
            key.type === CoseKeyType.EC2 -> algorithm.algorithm is EcdsaAlgorithm
            key.type === CoseKeyType.RSA -> algorithm.algorithm is RsaAlgorithm
            else -> false
        }
        if (!fits) throw IllegalArgumentException("Algorithm and Key Type mismatch")
    }
    return key.copy(algorithm = algorithm ?: existing, keyId = keyId)
}


private const val COSE_KID = "coseKid"
/** The COSE key identifier (`kid`) of this key, kept as an additional property of the key. Setting it to `null` removes it. */
var PublicKey.coseKid: ByteArray?
    get() = additionalProperties[COSE_KID]?.decodeToByteArray(Base64UrlStrict)
    set(value) {
        value?.also { additionalProperties[COSE_KID] = value.encodeToString(Base64UrlStrict) }
            ?: additionalProperties.remove(COSE_KID)
    }

/** The COSE key identifier (`kid`) of this key, kept as an additional property of the key. Setting it to `null` removes it. */
var SymmetricKey<*>.coseKid: ByteArray?
    get() = additionalProperties[COSE_KID]?.decodeToByteArray(Base64UrlStrict)
    set(value) {
        value?.also { additionalProperties[COSE_KID] = value.encodeToString(Base64UrlStrict) }
            ?: additionalProperties.remove(COSE_KID)
    }

/**
 * Encapsulates serializing and deserializing all types of COSE keys.
 * Actually, no [CoseKey] object is ever directly (de)serialized. Instead, all the whole structure of a [CoseKey]
 * is duplicated into a discrete class used solely for (de)serialization. For EC keys using point compression, this wrapper is [CompressedCompoundCoseKeySerialContainer],
 * for all other key types, it is [UncompressedCompoundCoseKeySerialContainer]
 * Both od these are flattened mammoth data structures devoid of encapsulation, as demanded by the COSE spec.
 * Internally,  deserialization employs a map to as a lookup table for CborLabels to reconstruct the correct key using the flattened mammoth.
 */
@OptIn(ExperimentalSerializationApi::class)
object CoseKeySerializer : KSerializer<CoseKey> {

    @Serializable
    private class UncompressedCompoundCoseKeySerialContainer(
        @CborLabel(1)
        @SerialName("kty")
        val type: CoseKeyType,
        @CborLabel(2)
        @SerialName("kid")
        @ByteString
        val keyId: ByteArray? = null,
        @CborLabel(3)
        @SerialName("alg")
        val algorithm: CoseAlgorithm.Signature? = null,
        @CborLabel(4)
        @SerialName("key_ops")
        val operations: Array<CoseKeyOperation>? = null,
        @CborLabel(5)
        @SerialName("Base IV")
        @ByteString
        val baseIv: ByteArray? = null,
        @CborLabel(-1)
        @SerialName("crv")
        val curve: CoseEllipticCurve? = null,
        @CborLabel(-2)
        @SerialName("x")
        @ByteString
        val x: ByteArray? = null,
        @CborLabel(-3)
        @SerialName("y")
        @ByteString
        val y: ByteArray? = null,
        @CborLabel(-1)
        @SerialName("n")
        val n: ByteArray? = null,
        @CborLabel(-2)
        @SerialName("e")
        @ByteString
        val e: ByteArray? = null,
        @CborLabel(-4)
        @SerialName("d")
        @ByteString
        val d: ByteArray? = null,
        @CborLabel(-1)
        @SerialName("k")
        @ByteString
        val k: ByteArray? = null,
    ) {
        constructor(src: CoseKey) : this(
            src.type,
            src.keyId,
            src.algorithm?.let { it as CoseAlgorithm.Signature },
            src.operations,
            src.baseIv,
            if (src.keyParams is CoseKeyParams.EcKeyParams<*>) src.keyParams.curve else null,
            if (src.keyParams is CoseKeyParams.EcKeyParams<*>) src.keyParams.x else null,
            when (src.keyParams) {
                is CoseKeyParams.EcYByteArrayParams -> src.keyParams.y
                is CoseKeyParams.EcYBoolParams -> throw SerializationException("EC Point Compression is unsupported by this container")
                else -> null
            },
            when (val params = src.keyParams) {
                is CoseKeyParams.RsaParams -> params.n
                else -> null
            },
            when (val params = src.keyParams) {
                is CoseKeyParams.RsaParams -> params.e
                else -> null
            },
            when (val params = src.keyParams) {
                is CoseKeyParams.SymmKeyParams -> params.k
                else -> null
            },
            when (val params = src.keyParams) {
                is CoseKeyParams.RsaParams -> params.d
                is CoseKeyParams.EcKeyParams<*> -> params.d
                else -> null
            },
        )
    }

    private interface SerialContainer {
        fun toCoseKey(): CoseKey
    }

    /** An AKP public key (RFC 9964 Section 3), for encoding only: `alg` and `pub` are required. */
    @Serializable
    private class CoseAkpKeySerialContainer(
        @CborLabel(1)
        @SerialName("kty")
        val type: CoseKeyType,
        @CborLabel(2)
        @SerialName("kid")
        @ByteString
        val keyId: ByteArray? = null,
        @CborLabel(3)
        @SerialName("alg")
        val algorithm: CoseAlgorithm,
        @CborLabel(4)
        @SerialName("key_ops")
        val operations: Array<CoseKeyOperation>? = null,
        @CborLabel(5)
        @SerialName("Base IV")
        @ByteString
        val baseIv: ByteArray? = null,
        @CborLabel(-1)
        @SerialName("pub")
        @ByteString
        val pub: ByteArray,
    ) {
        constructor(src: CoseKey) : this(
            type = src.type.also {
                if (it !== CoseKeyType.AKP) throw SerializationException("AKP key parameters require kty AKP, not $it")
            },
            keyId = src.keyId,
            algorithm = src.algorithm ?: throw SerializationException("An AKP key requires alg (RFC 9964 Section 3)"),
            operations = src.operations,
            baseIv = src.baseIv,
            pub = (src.keyParams as CoseKeyParams.AkpParams).pub,
        )
    }


    @Serializable
    private class CoseUncompressedEcKeySerialContainer(
        @CborLabel(1)
        @SerialName("kty")
        val type: CoseKeyType,
        @CborLabel(2)
        @SerialName("kid")
        @ByteString
        val keyId: ByteArray? = null,
        @CborLabel(3)
        @SerialName("alg")
        val algorithm: CoseAlgorithm.Signature? = null,
        @CborLabel(4)
        @SerialName("key_ops")
        val operations: Array<CoseKeyOperation>? = null,
        @CborLabel(5)
        @SerialName("Base IV")
        @ByteString
        val baseIv: ByteArray? = null,
        @CborLabel(-1)
        @SerialName("crv")
        val curve: CoseEllipticCurve? = null,
        @CborLabel(-2)
        @SerialName("x")
        @ByteString
        val x: ByteArray? = null,
        @CborLabel(-3)
        @SerialName("y")
        @ByteString
        val y: ByteArray? = null,
        @CborLabel(-4)
        @SerialName("d")
        @ByteString
        val d: ByteArray? = null,
    ) : SerialContainer {
        init {
            if (type != CoseKeyType.EC2) throw IllegalArgumentException("Not an EC key!")
        }

        override fun toCoseKey() =
            CoseKey(
                type,
                keyId,
                algorithm,
                operations,
                baseIv,
                CoseKeyParams.EcYByteArrayParams(curve, x, y, d)
            )

    }


    @Serializable
    private class CoseRsaKeySerialContainer(
        @CborLabel(1)
        @SerialName("kty")
        val type: CoseKeyType,
        @CborLabel(2)
        @SerialName("kid")
        @ByteString
        val keyId: ByteArray? = null,
        @CborLabel(3)
        @SerialName("alg")
        val algorithm: CoseAlgorithm.Signature? = null,
        @CborLabel(4)
        @SerialName("key_ops")
        val operations: Array<CoseKeyOperation>? = null,
        @CborLabel(5)
        @SerialName("Base IV")
        @ByteString
        val baseIv: ByteArray? = null,
        @CborLabel(-1)
        @SerialName("n")
        val n: ByteArray? = null,
        @CborLabel(-2)
        @SerialName("e")
        @ByteString
        val e: ByteArray? = null,
        @CborLabel(-4)
        @SerialName("d")
        @ByteString
        val d: ByteArray? = null,
    ) : SerialContainer {
        init {
            if (type != CoseKeyType.RSA) throw IllegalArgumentException("Not an RSA key!")
        }

        override fun toCoseKey() = CoseKey(
            type,
            keyId,
            algorithm,
            operations,
            baseIv,
            CoseKeyParams.RsaParams(n, e, d)
        )
    }

    @Serializable
    private class CoseSymmKeySerialContainer(
        @CborLabel(1)
        @SerialName("kty")
        val type: CoseKeyType,
        @CborLabel(2)
        @SerialName("kid")
        @ByteString
        val keyId: ByteArray? = null,
        @CborLabel(3)
        @SerialName("alg")
        val algorithm: CoseAlgorithm.Symmetric? = null,
        @CborLabel(4)
        @SerialName("key_ops")
        val operations: Array<CoseKeyOperation>? = null,
        @CborLabel(5)
        @SerialName("Base IV")
        @ByteString
        val baseIv: ByteArray? = null,
        @CborLabel(-1)
        @SerialName("k")
        val k: ByteArray? = null,
    ) : SerialContainer {
        init {
            if (type != CoseKeyType.SYMMETRIC) throw IllegalArgumentException("Not a symmetric key!")
            if (k == null) throw IllegalArgumentException("Parameter k not optional for symmetric keys")
        }

        constructor(src: CoseKey) : this(
            type = src.type,
            keyId = src.keyId,
            algorithm = src.algorithm?.let { it as CoseAlgorithm.Symmetric },
            operations = src.operations,
            baseIv = src.baseIv,
            k = (src.keyParams as CoseKeyParams.SymmKeyParams).k
        )

        override fun toCoseKey() =
            CoseKey(
                type,
                keyId,
                algorithm,
                operations,
                baseIv,
                CoseKeyParams.SymmKeyParams(k!!)
            )

    }

    override val descriptor: SerialDescriptor
        get() = UncompressedCompoundCoseKeySerialContainer.serializer().descriptor

    override fun deserialize(decoder: Decoder): CoseKey {
        val mapDescriptor = MapSerializer(Long.serializer(), ByteArraySerializer()).descriptor
        val labels = mapOf<String, Long>(
            "kty" to 1,
            "kid" to 2,
            "alg" to 3,
            "key_ops" to 4,
            "Base IV" to 5,
            "k/n/crv" to -1,
            "x/e" to -2,
            "y" to -3,
            "d" to -4
        )

        var type: CoseKeyType? = null
        var keyId: ByteArray? = null
        var alg: CoseAlgorithm? = null
        var keyOps: Array<CoseKeyOperation>? = null
        var baseIv: ByteArray? = null
        var nKCrv: Any? = null
        var xOrE: ByteArray? = null
        var y: ByteArray? = null
        var yBool: Boolean? = null
        var d: ByteArray? = null
        var isCompressed = false

        decoder.decodeStructure(mapDescriptor) {
            var currentLabel: Long? = null
            while (true) {
                val index = decodeElementIndex(mapDescriptor)
                when {
                    index == CompositeDecoder.DECODE_DONE -> break
                    index % 2 == 0 -> currentLabel = decodeLongElement(mapDescriptor, index)
                    else -> {
                        val label = currentLabel
                            ?: throw SerializationException("Malformed COSE key map: value without key label")
                        when (label) {
                            labels["kty"] -> type =
                                decodeSerializableElement(
                                    mapDescriptor,
                                    index,
                                    CoseKeyTypeSerializer
                                )

                            labels["kid"] -> keyId =
                                decodeNullableSerializableElement(
                                    mapDescriptor,
                                    index,
                                    ByteArraySerializer()
                                )

                            labels["alg"] -> alg =
                                decodeNullableSerializableElement(
                                    mapDescriptor,
                                    index,
                                    CoseAlgorithmSerializer
                                )

                            labels["key_ops"] -> keyOps =
                                decodeNullableSerializableElement(
                                    mapDescriptor,
                                    index,
                                    ArraySerializer(CoseKeyOperationSerializer)
                                )

                            labels["k/n/crv"] -> {
                                val currentType = type
                                if (currentType != null) {
                                    val deser = when (currentType) {
                                        CoseKeyType.EC2 -> CoseEllipticCurveSerializer
                                        CoseKeyType.RSA, CoseKeyType.SYMMETRIC, CoseKeyType.AKP -> ByteArraySerializer()
                                        else -> throw UnsupportedCryptoException("Unsupported COSE key type $currentType")
                                    }
                                    nKCrv = decodeNullableSerializableElement(
                                        mapDescriptor,
                                        index,
                                        deser
                                    )
                                } else {
                                    // We don't know yet if its EC2 or RSA, so try bytes first, then Curve
                                    nKCrv = decodeElementFirstOf(
                                        mapDescriptor,
                                        index,
                                        ByteArraySerializer(),
                                        CoseEllipticCurveSerializer
                                    ).decoded
                                }
                            }

                            labels["x/e"] -> xOrE =
                                decodeNullableSerializableElement(
                                    mapDescriptor,
                                    index,
                                    ByteArraySerializer()
                                )

                            // byte string for uncompressed, boolean (sign bit) for compressed EC keys
                            labels["y"] -> when (val decoded = decodeElementFirstOf(
                                mapDescriptor,
                                index,
                                ByteArraySerializer(),
                                Boolean.serializer()
                            )) {
                                is FirstOf.First -> y = decoded.value
                                is FirstOf.Second -> {
                                    isCompressed = true
                                    yBool = decoded.value
                                }
                            }

                            labels["d"] -> d =
                                decodeNullableSerializableElement(
                                    mapDescriptor,
                                    index,
                                    ByteArraySerializer()
                                )

                            else -> throw SerializationException("Unsupported COSE key label: $label")
                        }
                        currentLabel = null
                    }
                }
            }
        }
        val decodedType = type ?: throw SerializationException("No key type specified!")
        return when (decodedType) {
            CoseKeyType.EC2 -> {
                if (!isCompressed) CoseUncompressedEcKeySerialContainer(
                    decodedType,
                    keyId,
                    alg?.let { it as CoseAlgorithm.Signature },
                    keyOps,
                    baseIv,
                    nKCrv as? CoseEllipticCurve?,
                    xOrE,
                    y,
                    d
                ).toCoseKey()
                else CoseCompressedEcKeySerialContainer(
                    decodedType,
                    keyId,
                    alg?.let { it as CoseAlgorithm.Signature },
                    keyOps,
                    baseIv,
                    nKCrv as? CoseEllipticCurve?,
                    xOrE,
                    yBool,
                    d
                ).toCoseKey()
            }

            CoseKeyType.RSA -> {
                CoseRsaKeySerialContainer(
                    decodedType,
                    keyId,
                    alg?.let { it as CoseAlgorithm.Signature },
                    keyOps,
                    baseIv,
                    nKCrv as ByteArray?,
                    xOrE,
                    d
                ).toCoseKey()
            }

            CoseKeyType.SYMMETRIC -> {
                CoseSymmKeySerialContainer(
                    decodedType,
                    keyId,
                    alg?.let { it as CoseAlgorithm.Symmetric },
                    keyOps,
                    baseIv,
                    nKCrv as ByteArray?,
                ).toCoseKey()
            }

            CoseKeyType.AKP -> {
                if (xOrE != null) throw SerializationException("Private AKP keys (label -2) are not supported")
                if (y != null || yBool != null || d != null)
                    throw SerializationException("An AKP key has no parameters -3 or -4")
                CoseKey(
                    type = decodedType,
                    keyId = keyId,
                    algorithm = alg ?: throw SerializationException("An AKP key requires alg (RFC 9964 Section 3)"),
                    operations = keyOps,
                    baseIv = baseIv,
                    keyParams = CoseKeyParams.AkpParams(
                        pub = nKCrv as? ByteArray ?: throw SerializationException("An AKP key requires pub (label -1)"),
                    ),
                )
            }

            else -> throw UnsupportedCryptoException("Unsupported COSE key type $decodedType")
        }
    }

    override fun serialize(encoder: Encoder, value: CoseKey) {
        when (value.keyParams) {
            is CoseKeyParams.AkpParams -> encoder.encodeSerializableValue(
                CoseAkpKeySerialContainer.serializer(),
                CoseAkpKeySerialContainer(value)
            )

            is CoseKeyParams.EcYBoolParams -> encoder.encodeSerializableValue(
                CompressedCompoundCoseKeySerialContainer.serializer(),
                CompressedCompoundCoseKeySerialContainer(value)
            )

            is CoseKeyParams.SymmKeyParams -> encoder.encodeSerializableValue(
                CoseSymmKeySerialContainer.serializer(),
                CoseSymmKeySerialContainer(value)
            )

            is CoseKeyParams.EcYByteArrayParams, is CoseKeyParams.RsaParams, null -> encoder.encodeSerializableValue(
                UncompressedCompoundCoseKeySerialContainer.serializer(),
                UncompressedCompoundCoseKeySerialContainer(value)
            )

            else -> throw UnsupportedCryptoException("Unsupported COSE key parameters ${value.keyParams::class.simpleName}")
        }
    }


    @Serializable
    private class CompressedCompoundCoseKeySerialContainer(
        @CborLabel(1)
        @SerialName("kty")
        val type: CoseKeyType,
        @CborLabel(2)
        @SerialName("kid")
        @ByteString
        val keyId: ByteArray? = null,
        @CborLabel(3)
        @SerialName("alg")
        val algorithm: CoseAlgorithm.Signature? = null,
        @CborLabel(4)
        @SerialName("key_ops")
        val operations: Array<CoseKeyOperation>? = null,
        @CborLabel(5)
        @SerialName("Base IV")
        @ByteString
        val baseIv: ByteArray? = null,
        @CborLabel(-1)
        @SerialName("crv")
        val curve: CoseEllipticCurve? = null,
        @CborLabel(-2)
        @SerialName("x")
        @ByteString
        val x: ByteArray? = null,
        @CborLabel(-3)
        @SerialName("y")
        @ByteString
        val y: Boolean? = null,
        @CborLabel(-1)
        @SerialName("n")
        val n: ByteArray? = null,
        @CborLabel(-2)
        @SerialName("e")
        @ByteString
        val e: ByteArray? = null,
        @CborLabel(-4)
        @SerialName("d")
        @ByteString
        val d: ByteArray? = null,
        @CborLabel(-1)
        @SerialName("k")
        @ByteString
        val k: ByteArray? = null,
    ) {
        constructor(src: CoseKey) : this(
            src.type,
            src.keyId,
            src.algorithm?.let { it as CoseAlgorithm.Signature },
            src.operations,
            src.baseIv,
            if (src.keyParams is CoseKeyParams.EcKeyParams<*>) src.keyParams.curve else null,
            if (src.keyParams is CoseKeyParams.EcKeyParams<*>) src.keyParams.x else null,
            when (src.keyParams) {
                is CoseKeyParams.EcYBoolParams -> src.keyParams.y
                is CoseKeyParams.EcYByteArrayParams -> throw IllegalArgumentException(
                    "this container demands EC point compression"
                )

                else -> null
            },
            when (val params = src.keyParams) {
                is CoseKeyParams.RsaParams -> params.n
                else -> null
            },
            when (val params = src.keyParams) {
                is CoseKeyParams.RsaParams -> params.e
                else -> null
            },
            when (val params = src.keyParams) {
                is CoseKeyParams.SymmKeyParams -> params.k
                else -> null
            },
            when (val params = src.keyParams) {
                is CoseKeyParams.RsaParams -> params.d
                is CoseKeyParams.EcKeyParams<*> -> params.d
                else -> null
            },
        )
    }


    @Serializable
    internal class CoseCompressedEcKeySerialContainer(
        @CborLabel(1)
        @SerialName("kty")
        val type: CoseKeyType,
        @CborLabel(2)
        @SerialName("kid")
        @ByteString
        val keyId: ByteArray? = null,
        @CborLabel(3)
        @SerialName("alg")
        val algorithm: CoseAlgorithm.Signature? = null,
        @CborLabel(4)
        @SerialName("key_ops")
        val operations: Array<CoseKeyOperation>? = null,
        @CborLabel(5)
        @SerialName("Base IV")
        @ByteString
        val baseIv: ByteArray? = null,
        @CborLabel(-1)
        @SerialName("crv")
        val curve: CoseEllipticCurve? = null,
        @CborLabel(-2)
        @SerialName("x")
        @ByteString
        val x: ByteArray? = null,
        @CborLabel(-3)
        @SerialName("y")
        @ByteString
        val y: Boolean? = null,
        @CborLabel(-4)
        @SerialName("d")
        @ByteString
        val d: ByteArray? = null,
    ) : SerialContainer {
        init {
            if (type != CoseKeyType.EC2) throw IllegalArgumentException("Not an EC key!")
        }

        override fun toCoseKey() =
            CoseKey(
                type,
                keyId,
                algorithm,
                operations,
                baseIv,
                CoseKeyParams.EcYBoolParams(curve, x, y, d)
            )

    }
}
