package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.ServiceLoader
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
import com.ionspin.kotlin.bignum.integer.Sign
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
     * Converts this key to a [PublicKey]. More details in [CoseKeyParams.RsaParams.toPublicKey],
     * [CoseKeyParams.EcYBoolParams.toPublicKey] or [CoseKeyParams.EcYByteArrayParams.toPublicKey].
     * Keys of types other than EC2, RSA and symmetric ones are converted by the registered [CoseKeyFormatProvider]s.
     *
     * @throws IllegalArgumentException if the parameters of a built-in key type are missing or invalid.
     * @throws UnsupportedCryptoException if no provider can convert a key of a contributed type.
     */
    override fun toPublicKey(): PublicKey =
        when (type) {
            CoseKeyType.EC2, CoseKeyType.RSA, CoseKeyType.SYMMETRIC ->
                requireNotNull(keyParams) { "No public key parameters!" }.toPublicKey()

            else -> ServiceLoader.load<CoseKeyFormatProvider>().get(type) { toPublicKey(this@CoseKey) }
        }.apply { coseKid = keyId }


    @Deprecated("To be removed in next release")
    fun serialize() = coseCompliantSerializer.encodeToByteArray(this)

    /**
     * Contains convenience functions
     */
    companion object {

        @Deprecated("To be removed in next release")
        @Throws(Throwable::class)
        fun deserialize(it: ByteArray) =
            coseCompliantSerializer.decodeFromByteArray<CoseKey>(it)

        @Throws(Throwable::class)
        fun fromDid(input: String): CoseKey =
            PublicKey.fromDid(input).toCoseKey()

        @Throws(Throwable::class)
        fun fromCoordinates(
            curve: CoseEllipticCurve,
            x: ByteArray,
            y: ByteArray,
        ): CoseKey =
            EcdsaPublicKey.fromUncompressed(curve.toEcCurve(), x, y).toCoseKey()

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
 * Converts a [PublicKey] to a [CoseKey]. Keys other than EC and RSA are converted by the registered
 * [CoseKeyFormatProvider]s.
 *
 * If [algorithm] is not set the key can be used for any algorithm with the same key type (RFC 8152). Providers may set
 * it nonetheless, e.g. for the AKP key type, which requires it.
 * @throws IllegalArgumentException for invalid key type and algorithm pairs
 * @throws UnsupportedCryptoException if the key has no COSE representation for [algorithm]
 */
@Throws(Throwable::class)
fun PublicKey.toCoseKey(
    algorithm: CoseAlgorithm.Signature? = null,
    keyId: ByteArray? = this.coseKid
): CoseKey =
    when (this) {
        is EcdsaPublicKey ->
            if ((algorithm != null) && (algorithm.algorithm !is EcdsaAlgorithm))
                throw IllegalArgumentException("Algorithm and Key Type mismatch")
            else {
                val keyParams = if (this.preferCompressedRepresentation) {
                    CoseKeyParams.EcYBoolParams(
                        curve = curve.toCoseCurve(),
                        x = xBytes,
                        y = (this.yCompressed == Sign.POSITIVE)
                    )
                } else
                    CoseKeyParams.EcYByteArrayParams(
                        curve = curve.toCoseCurve(),
                        x = xBytes,
                        y = yBytes
                    )
                CoseKey(
                    keyParams = keyParams,
                    type = CoseKeyType.EC2,
                    keyId = keyId,
                    algorithm = algorithm
                )
            }

        is RsaPublicKey ->
            if ((algorithm != null) &&
                !(algorithm is CoseAlgorithm.Signature.Custom && algorithm.algorithm is RsaAlgorithm) &&
                (algorithm !in listOf(
                    CoseAlgorithm.Signature.PS256,
                    CoseAlgorithm.Signature.PS384,
                    CoseAlgorithm.Signature.PS512,
                    CoseAlgorithm.Signature.RS256,
                    CoseAlgorithm.Signature.RS384,
                    CoseAlgorithm.Signature.RS512,
                    CoseAlgorithm.Signature.RS1
                ))
            ) throw IllegalArgumentException("Algorithm and Key Type mismatch")
            else
                CoseKey(
                    keyParams = CoseKeyParams.RsaParams(
                        n = n.magnitude,
                        e = e.magnitude
                    ),
                    type = CoseKeyType.RSA,
                    keyId = keyId,
                    algorithm = algorithm
                )
        else -> ServiceLoader.load<CoseKeyFormatProvider>()
            .get(this) { toCoseKey(it, algorithm) }
            .copy(keyId = keyId)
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

    /** Key types contributed by a [CoseKeyFormatProvider], see [CoseKeyParams.AkpParams]. */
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
        val algorithm: CoseAlgorithm? = null,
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
        val pub: ByteArray? = null,
        @CborLabel(-2)
        @SerialName("priv")
        @ByteString
        val priv: ByteArray? = null,
    ) : SerialContainer {
        constructor(src: CoseKey) : this(
            type = src.type,
            keyId = src.keyId,
            algorithm = src.algorithm,
            operations = src.operations,
            baseIv = src.baseIv,
            pub = (src.keyParams as CoseKeyParams.AkpParams).pub,
            priv = src.keyParams.priv,
        )

        override fun toCoseKey() =
            CoseKey(type, keyId, algorithm, operations, baseIv, CoseKeyParams.AkpParams(pub, priv))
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
                                        else -> ByteArraySerializer()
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

            else -> {
                if (y != null || isCompressed || d != null)
                    throw SerializationException("Unsupported COSE key parameters for key type $decodedType")
                CoseAkpKeySerialContainer(
                    decodedType,
                    keyId,
                    alg,
                    keyOps,
                    baseIv,
                    nKCrv?.let { it as? ByteArray ?: throw SerializationException("COSE key parameter pub is no byte string") },
                    xOrE,
                ).toCoseKey()
            }
        }
    }

    override fun serialize(encoder: Encoder, value: CoseKey) {
        when (value.keyParams) {
            is CoseKeyParams.EcYBoolParams -> encoder.encodeSerializableValue(
                CompressedCompoundCoseKeySerialContainer.serializer(),
                CompressedCompoundCoseKeySerialContainer(value)
            )

            is CoseKeyParams.SymmKeyParams -> encoder.encodeSerializableValue(
                CoseSymmKeySerialContainer.serializer(),
                CoseSymmKeySerialContainer(value)
            )

            is CoseKeyParams.AkpParams -> encoder.encodeSerializableValue(
                CoseAkpKeySerialContainer.serializer(),
                CoseAkpKeySerialContainer(value)
            )

            else -> encoder.encodeSerializableValue(
                UncompressedCompoundCoseKeySerialContainer.serializer(),
                UncompressedCompoundCoseKeySerialContainer(value)
            )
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
