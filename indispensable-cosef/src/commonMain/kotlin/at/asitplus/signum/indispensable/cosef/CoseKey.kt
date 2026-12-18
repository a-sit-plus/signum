package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.cosef.io.Base16Strict
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.CborView
import at.asitplus.signum.indispensable.cosef.io.decodeCurrentView
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCode
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.symmetric.*
import at.asitplus.signum.internals.sha256
import at.asitplus.signum.indispensable.io.decodeBase64UrlStrict
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.*
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import at.asitplus.signum.indispensable.cosef.io.cborRawMapDescriptor
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.builtins.SetSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.descriptors.buildClassSerialDescriptor
import kotlinx.serialization.encoding.encodeStructure

/**
 * A COSE key (`COSE_Key`, [RFC 9052 Section 7](https://www.rfc-editor.org/rfc/rfc9052.html#section-7)) holding a
 * public or a symmetric key: the key type [type] (`kty`), the common parameters [keyId] (`kid`), [algorithm] (`alg`),
 * [operations] (`key_ops`) and [baseIv] (`Base IV`), and the parameters of the key type in [keyParams]
 * ([RFC 9053 Section 7](https://www.rfc-editor.org/rfc/rfc9053.html#section-7) for OKP, EC2 and symmetric keys,
 * [RFC 8230 Section 4](https://www.rfc-editor.org/rfc/rfc8230.html#section-4) for RSA keys, RFC 9964 Section 3 for
 * AKP keys).
 *
 * The key type parameters reuse the same labels across key types (label -1 is `crv` of an OKP or EC2 key, `n` of an
 * RSA key and `k` of a symmetric key), and the `y` coordinate of an EC2 key is a byte string or, for a compressed point, a
 * sign bit. [CoseKeySerializer] tells them apart by the key type and by the type of the value. Decode a key with
 * [coseCompliantSerializer]; any other format refuses.
 *
 * Unknown values are not all kept (known limitations, the same as those of _Indispensable Josef_'s `JsonWebKey`):
 * * an unknown integer `kty` decodes to a [CoseKeyType.UNKNOWN] and a text `kty` to a `null` [type]; the key type
 *   parameters are then dropped;
 * * an unknown integer `crv` decodes to a [CoseEllipticCurve.UNKNOWN] and a text `crv` to a `null`
 *   [CoseKeyParams.EcKeyParams.curve];
 * * labels this class does not model are dropped, and so are the private key parameters (OKP and EC2 `d`, the RSA
 *   private key parameters, AKP `priv`): a [CoseKey] holds public and symmetric keys only;
 * * duplicate [operations] merge.
 *
 * An unknown `alg` keeps its identifier as a [CoseAlgorithm.UNKNOWN], and an unknown `key_ops` value as a
 * [CoseKeyOperation.UNKNOWN]. A key decoded and encoded again therefore need not be the COSE_Key that was received,
 * and a key whose [type] is `null` encodes without the required `kty`.
 */
@OptIn(ExperimentalSerializationApi::class)
@Serializable(with = CoseKeySerializer::class)
data class CoseKey(
    /** The key type (`kty`, label 1); `null` if it was absent or a text string, [CoseKeyType.UNKNOWN] if unknown. */
    val type: CoseKeyType?,
    /** The key ID (`kid`, label 2). */
    val keyId: ByteArray? = null,
    /** The algorithm the key is restricted to (`alg`, label 3); an [CoseAlgorithm.UNKNOWN] keeps an unknown one. */
    val algorithm: CoseAlgorithm? = null,
    /** The operations the key may be used for (`key_ops`, label 4). */
    val operations: Set<CoseKeyOperation>? = null,
    /** The base IV (`Base IV`, label 5). */
    val baseIv: ByteArray? = null,
    /** The parameters of the key type; `null` for a key without a known [type]. */
    val keyParams: CoseKeyParams?,
) : SpecializedPublicKey, SpecializedSymmetricKey {
    override fun toString(): String {
        return "CoseKey(type=$type," +
                " keyId=${keyId?.encodeToString(Base16Strict)}," +
                " algorithm=$algorithm," +
                " operations=$operations," +
                " baseIv=${baseIv?.encodeToString(Base16Strict)}," +
                " keyParams=$keyParams)"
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
        if (operations != other.operations) return false
        if (baseIv != null) {
            if (other.baseIv == null) return false
            if (!baseIv.contentEquals(other.baseIv)) return false
        } else if (other.baseIv != null) return false
        if (keyParams != other.keyParams) return false

        return true
    }

    override fun hashCode(): Int {
        var result = type?.hashCode() ?: 0
        result = 31 * result + (keyId?.contentHashCode() ?: 0)
        result = 31 * result + (algorithm?.hashCode() ?: 0)
        result = 31 * result + (operations?.hashCode() ?: 0)
        result = 31 * result + (baseIv?.contentHashCode() ?: 0)
        result = 31 * result + (keyParams?.hashCode() ?: 0)
        return result
    }

    /**
     * The SHA-256 COSE Key Thumbprint of this key as a URI
     * ([RFC 9679 Section 5.7](https://www.rfc-editor.org/rfc/rfc9679#section-5.7)):
     * `urn:ietf:params:oauth:ckt:sha-256:` followed by the base64url-encoded [coseKeyThumbprint].
     *
     * Throws [IllegalArgumentException] if a required parameter is missing, or the key type defines none (an unknown
     * or missing `kty`).
     */
    val coseKeyThumbprintUri: String by lazy {
        "urn:ietf:params:oauth:ckt:sha-256:" + coseKeyThumbprint().encodeToString(Base64UrlStrict)
    }

    /**
     * The public key of this COSE key, decoded by the registered [CosePublicKeyFormatProvider]s. The result retains
     * this COSE key as its source representation, so [PublicKey.coseKey] returns it unchanged, and carries its `kid`
     * as [coseKid].
     *
     * @throws UnsupportedCryptoException if no provider decodes this key, such as a key of an unknown type, or an AKP
     * key whose [algorithm] is [CoseAlgorithm.UNKNOWN]. A malformed key of a supported kind (e.g. an EC2 key without
     * `x`) is reported the same way, with the provider's exception as diagnostic.
     */
    override fun toPublicKey(): PublicKey = decodeCosePublicKey(this)

    /**
     * A copy of this key with the required parameters only, as the COSE Key Thumbprint hashes them
     * ([RFC 9679 Section 4](https://www.rfc-editor.org/rfc/rfc9679#section-4)): `kty` and the public key parameters
     * (for an OKP key `crv` and `x`, RFC 9679 Section 4.1), plus
     * `alg` for AKP keys ([RFC 9964 Section 6](https://www.rfc-editor.org/rfc/rfc9964#section-6)). An EC2 key with a
     * compressed point is decompressed, as RFC 9679 Section 4.2 requires.
     *
     * @throws IllegalArgumentException if a required parameter is missing, or the key type defines none
     * @throws at.asitplus.signum.UnsupportedCryptoException for a compressed EC2 point on a curve that is not built in
     */
    @Throws(Throwable::class)
    fun toMinimalCoseKey(): CoseKey = when (type) {
        CoseKeyType.OKP -> {
            val params = keyParams as? CoseKeyParams.OkpParams
                ?: throw IllegalArgumentException("An OKP key requires OKP key parameters")
            CoseKey(
                type = CoseKeyType.OKP,
                keyParams = CoseKeyParams.OkpParams(
                    curve = requireNotNull(params.curve) { "An OKP key requires crv" },
                    x = requireNotNull(params.x) { "An OKP key requires x" },
                )
            )
        }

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
     * confirmation claim (RFC 9679 Section 5.6). [coseKeyThumbprintUri] is its URI form.
     *
     * @throws IllegalArgumentException if a required parameter is missing, or the key type defines none
     */
    @Throws(Throwable::class)
    fun coseKeyThumbprint(): ByteArray = coseCompliantSerializer.encodeToByteArray(toMinimalCoseKey()).sha256()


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

        /**
         * The COSE key of the public key in the DID [input]. Its `kid` is the UTF-8 encoding of the key's canonical
         * did:key ([PublicKey.didEncoded], base58btc), followed by `#` and the key's own identifier if [input] has a
         * fragment. So every spelling that [PublicKey.fromDid] accepts for a key gives the same `kid`.
         */
        @Throws(Throwable::class)
        fun fromDid(input: String): CoseKey {
            val key = PublicKey.fromDid(input)
            val did = key.didEncoded
            val keyId = if ('#' in input) "$did#${did.substringAfter("did:key:")}" else did
            return key.coseKey.copy(keyId = keyId.encodeToByteArray())
        }

        /** The COSE key of the EC public key with the coordinates [x] and [y] on [curve]. */
        @Throws(Throwable::class)
        fun fromCoordinates(
            curve: CoseEllipticCurve,
            x: ByteArray,
            y: ByteArray,
        ): CoseKey =
            EcdsaPublicKey.fromUncompressed(curve.toEcCurve().requireBuiltIn(), x, y).coseKey

        /**
         * A symmetric COSE key for the MAC [algorithm], holding [keyBytes] as `k`, with [keyId] as `kid` and the
         * operations [includedOps] as `key_ops` (none if empty).
         *
         * _Signum_ has no [SymmetricKey] for MACs, so [toSymmetricKey] rejects this key: MAC functions take the key
         * bytes, which are the `k` of its [CoseKeyParams.SymmKeyParams].
         *
         * @throws UnsupportedCryptoException if [algorithm] has no COSE identifier
         */
        @Throws(Throwable::class)
        fun forMacKey(
            algorithm: MessageAuthenticationCode,
            keyBytes: ByteArray,
            keyId: ByteArray?,
            vararg includedOps: CoseKeyOperation
        ) = CoseKey(
            CoseKeyType.SYMMETRIC,
            keyId = keyId,
            algorithm = algorithm.builtInCoseMacAlgorithm(),
            keyParams = CoseKeyParams.SymmKeyParams(keyBytes),
            operations = includedOps.toSet().ifEmpty { null },
        )

    }

    /**
     * The [SymmetricKey] of this COSE key: [CoseKeyParams.SymmKeyParams.k] for its [algorithm], which must be a
     * [CoseAlgorithm.SymmetricEncryption] algorithm.
     *
     * @throws IllegalArgumentException if this key holds no symmetric key bytes
     * @throws UnsupportedCryptoException if [algorithm] is absent, unknown, or no symmetric encryption algorithm. This
     * includes MAC algorithms (as in keys from [forMacKey]): _Signum_ has no [SymmetricKey] for them, so use the key
     * bytes [CoseKeyParams.SymmKeyParams.k] directly.
     */
    @Throws(Throwable::class)
    override fun toSymmetricKey(): SymmetricKey<*> {
        val params = keyParams as? CoseKeyParams.SymmKeyParams
            ?: throw IllegalArgumentException("No symmetric key bytes present")
        val alg = when (val algorithm = algorithm) {
            is CoseAlgorithm.SymmetricEncryption -> algorithm.algorithm
            is CoseAlgorithm.MAC -> throw UnsupportedCryptoException(
                "$algorithm is a MAC algorithm, which has no SymmetricKey: use the key bytes k of the key parameters"
            )
            null -> throw UnsupportedCryptoException("A COSE key without alg names no symmetric encryption algorithm")
            else -> throw UnsupportedCryptoException("$algorithm is no symmetric encryption algorithm")
        }
        require(alg.isAuthenticated() && alg.isIntegrated())
        return alg.keyFrom(params.k)
    }
}


/**
 * A symmetric COSE key holding the bytes of this key as `k`, with [baseIv] as `Base IV`, [keyId] as `kid`, the
 * operations [includedOps] as `key_ops` (none if empty) and [algorithm] as `alg`.
 *
 * [algorithm] defaults to the COSE algorithm of a built-in AES-GCM or ChaCha20-Poly1305 key (RFC 9053 Section 4);
 * pass it explicitly for any other key.
 *
 * @throws UnsupportedCryptoException if [algorithm] is not given and the key's algorithm has no built-in COSE mapping
 * @throws IllegalArgumentException if the key has a dedicated MAC key
 */
@SecretExposure
@Throws(Throwable::class)
fun SymmetricKey<*>.toCoseKey(
    baseIv: ByteArray? = null,
    keyId: ByteArray? = this.coseKid,
    vararg includedOps: CoseKeyOperation,
    algorithm: CoseAlgorithm.SymmetricEncryption = this.algorithm.builtInCoseAlgorithm(),
): CoseKey {
    require(!hasDedicatedMacKey()) //we don't support anything else

    return CoseKey(
        CoseKeyType.SYMMETRIC,
        keyId = keyId,
        algorithm = algorithm,
        operations = includedOps.toSet().ifEmpty { null },
        baseIv = baseIv,
        keyParams = CoseKeyParams.SymmKeyParams(secretKey)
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
    "Use the COSE key representation coseKey, which retains the COSE key a key was decoded from; set kid and alg " +
            "with copy. Unlike this function, copy does not check that alg fits the key.",
    ReplaceWith(
        "coseKey.copy(algorithm = algorithm ?: coseKey.algorithm, keyId = keyId)",
        "at.asitplus.signum.indispensable.cosef.coseKey",
    )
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
            existing != null -> existing.identifier == algorithm.identifier
            key.type == CoseKeyType.EC2 -> algorithm.algorithm is EcdsaAlgorithm
            key.type == CoseKeyType.RSA -> algorithm.algorithm is RsaAlgorithm
            else -> false
        }
        if (!fits) throw IllegalArgumentException("Algorithm and Key Type mismatch")
    }
    return key.copy(algorithm = algorithm ?: existing, keyId = keyId)
}


private const val COSE_KID = "coseKid"
/** The COSE key identifier (`kid`) of this key, kept as an additional property of the key. Setting it to `null` removes it. */
var PublicKey.coseKid: ByteArray?
    get() = additionalProperties[COSE_KID]?.decodeBase64UrlStrict()
    set(value) {
        value?.also { additionalProperties[COSE_KID] = value.encodeToString(Base64UrlStrict) }
            ?: additionalProperties.remove(COSE_KID)
    }

/** The COSE key identifier (`kid`) of this key, kept as an additional property of the key. Setting it to `null` removes it. */
var SymmetricKey<*>.coseKid: ByteArray?
    get() = additionalProperties[COSE_KID]?.decodeBase64UrlStrict()
    set(value) {
        value?.also { additionalProperties[COSE_KID] = value.encodeToString(Base64UrlStrict) }
            ?: additionalProperties.remove(COSE_KID)
    }

/**
 * Serializes [CoseKey]s of every key type.
 *
 * **Decoding** works with [coseCompliantSerializer] only. It reads the COSE_Key map as a whole: `kty` first,
 * wherever it appears, then the parameters it defines. Every malformed key (a value of the wrong type, a duplicate
 * label, a symmetric key without `k`, an AKP key without `alg` or `pub`) fails with a [SerializationException]. What [CoseKey] does not model is dropped (see [CoseKey]).
 *
 * **Encoding** writes the parameters in label order of the key type, `kty` first, in preferred encoding
 * (RFC 9052 Section 9), and leaves out absent ones. It works with a plain kotlinx `Cbor` too. AKP parameters under
 * another `kty`, or without `alg`, fail with a [SerializationException].
 */
@OptIn(ExperimentalSerializationApi::class)
object CoseKeySerializer : KSerializer<CoseKey> {

    override val descriptor: SerialDescriptor = buildClassSerialDescriptor("at.asitplus.signum.indispensable.cosef.CoseKey")

    override fun deserialize(decoder: Decoder): CoseKey {
        return coseKeyFromRaw(decoder.decodeCurrentView())
    }

    override fun serialize(encoder: Encoder, value: CoseKey) {
        when (val params = value.keyParams) {
            is CoseKeyParams.AkpParams -> {
                if (value.type != CoseKeyType.AKP)
                    throw SerializationException("AKP key parameters require kty AKP, not ${value.type}")
                if (value.algorithm == null) throw SerializationException("An AKP key requires alg (RFC 9964 Section 3)")
            }

            is CoseKeyParams.OkpParams -> if (value.type != CoseKeyType.OKP)
                throw SerializationException("OKP key parameters require kty OKP, not ${value.type}")

            is CoseKeyParams.EcYByteArrayParams, is CoseKeyParams.EcYBoolParams, is CoseKeyParams.RsaParams,
            is CoseKeyParams.SymmKeyParams, null -> {}

            else -> throw UnsupportedCryptoException("Unsupported COSE key parameters ${params::class.simpleName}")
        }
        val bytes = ByteArraySerializer()
        // The same labels as coseKeyFromRaw reads, absent values left out. The map descriptor writes byte arrays as
        // byte strings under any Cbor configuration.
        encoder.encodeStructure(cborRawMapDescriptor) {
            var index = 0
            fun <T : Any> entry(label: Long, serializer: SerializationStrategy<T>, entryValue: T?) {
                if (entryValue == null) return
                encodeLongElement(cborRawMapDescriptor, index++, label)
                encodeSerializableElement(cborRawMapDescriptor, index++, serializer, entryValue)
            }
            entry(CoseKeyLabels.KTY, CoseKeyTypeSerializer, value.type)
            entry(CoseKeyLabels.KID, bytes, value.keyId)
            entry(CoseKeyLabels.ALG, CoseAlgorithmSerializer, value.algorithm)
            entry(CoseKeyLabels.KEY_OPS, SetSerializer(CoseKeyOperationSerializer), value.operations)
            entry(CoseKeyLabels.BASE_IV, bytes, value.baseIv)
            when (val params = value.keyParams) {
                is CoseKeyParams.OkpParams -> {
                    entry(-1, CoseEllipticCurveSerializer, params.curve)
                    entry(-2, bytes, params.x)
                }

                is CoseKeyParams.EcYByteArrayParams -> {
                    entry(-1, CoseEllipticCurveSerializer, params.curve)
                    entry(-2, bytes, params.x)
                    entry(-3, bytes, params.y)
                }

                is CoseKeyParams.EcYBoolParams -> {
                    entry(-1, CoseEllipticCurveSerializer, params.curve)
                    entry(-2, bytes, params.x)
                    entry(-3, Boolean.serializer(), params.y)
                }

                is CoseKeyParams.RsaParams -> {
                    entry(-1, bytes, params.n)
                    entry(-2, bytes, params.e)
                }

                is CoseKeyParams.SymmKeyParams -> entry(-1, bytes, params.k)
                is CoseKeyParams.AkpParams -> entry(-1, bytes, params.pub)
                else -> {}
            }
        }
    }
}

/**
 * Interprets [raw] as a COSE_Key map (RFC 9052 Section 7): `kty` first, then the parameters of that key type. Labels
 * it does not model, and the private key parameters, are never read, so they are dropped whatever their value.
 *
 * @throws SerializationException for every malformed key
 */
internal fun coseKeyFromRaw(raw: CborView): CoseKey {
    if (raw.type != CborRaw.Type.MAP) throw SerializationException("A COSE_Key is a map, not ${raw.type}")
    val labels = HashMap<Long, CborView>()
    for ((key, value) in raw.entries()) {
        if (key.tags.isNotEmpty()) throw SerializationException("A COSE_Key label is an untagged int / tstr: $key")
        when (key.type) {
            CborRaw.Type.UNSIGNED_INT, CborRaw.Type.NEGATIVE_INT ->
                if (labels.put(key.long(), value) != null) throw SerializationException("Duplicate COSE_Key label $key")

            CborRaw.Type.TEXT_STRING -> {} // RFC 9052 defines no text label: an unknown label, dropped
            else -> throw SerializationException("A COSE_Key label is an int / tstr, not ${key.type}")
        }
    }

    /** The value of [label], which must be untagged, like the labels: RFC 9052 defines no tags on these values. */
    fun untagged(label: Long): CborView? = labels[label]?.also {
        if (it.tags.isNotEmpty()) throw SerializationException("COSE_Key parameter $label carries a CBOR tag")
    }

    val type = untagged(CoseKeyLabels.KTY)?.let { kty ->
        when (kty.type) {
            CborRaw.Type.UNSIGNED_INT, CborRaw.Type.NEGATIVE_INT ->
                kty.long().let { value ->
                    if ((value < Int.MIN_VALUE) || (value > Int.MAX_VALUE)) null
                    else CoseKeyType.decodeOrNull(value.toInt()) ?: CoseKeyType.UNKNOWN(value.toInt())
                }

            CborRaw.Type.TEXT_STRING -> null
            else -> throw SerializationException("COSE_Key kty is an int / tstr, not ${kty.type}")
        }
    }
    val algorithm = untagged(CoseKeyLabels.ALG)?.let { alg ->
        val identifier = alg.identifier("alg")
        when (identifier) {
            is CoseIdentifier.Numeric -> decodeCoseAlgorithmOrNull(identifier.value)
            else -> null
        } ?: CoseAlgorithm.UNKNOWN(identifier)
    }
    val operations = untagged(CoseKeyLabels.KEY_OPS)?.let { ops ->
        if (ops.type != CborRaw.Type.ARRAY) throw SerializationException("COSE_Key key_ops is an array, not ${ops.type}")
        ops.items().mapTo(LinkedHashSet()) { CoseKeyOperation.of(it.identifier("key_ops")) }
    }

    fun bytes(label: Long) = untagged(label)?.bytes()
    fun curve(label: Long) = untagged(label)?.let { crv ->
        when (crv.type) {
            CborRaw.Type.UNSIGNED_INT, CborRaw.Type.NEGATIVE_INT ->
                crv.long().let { value ->
                    if ((value < Int.MIN_VALUE) || (value > Int.MAX_VALUE)) null else CoseEllipticCurve.of(value.toInt())
                }

            CborRaw.Type.TEXT_STRING -> null
            else -> throw SerializationException("COSE_Key crv is an int / tstr, not ${crv.type}")
        }
    }

    // Read only the public parameters of the key type: OKP and EC2 d (-4), the RSA private parameters (-3 to -12) and
    // AKP priv (-2) are dropped, as are the parameters of a key whose type is unknown.
    val params: CoseKeyParams? = when (type) {
        CoseKeyType.OKP -> CoseKeyParams.OkpParams(curve(-1), bytes(-2))

        CoseKeyType.EC2 -> {
            // y is a byte string, or the sign bit of a compressed point (RFC 9053 Section 7.1.1)
            val y = untagged(-3L)
            if ((y != null) && ((y.type == CborRaw.Type.TRUE) || (y.type == CborRaw.Type.FALSE)))
                CoseKeyParams.EcYBoolParams(curve(-1), bytes(-2), y.bool())
            else CoseKeyParams.EcYByteArrayParams(curve(-1), bytes(-2), y?.bytes())
        }

        CoseKeyType.RSA -> CoseKeyParams.RsaParams(bytes(-1), bytes(-2))
        CoseKeyType.SYMMETRIC -> CoseKeyParams.SymmKeyParams(
            bytes(-1) ?: throw SerializationException("A symmetric key requires k (label -1)")
        )

        CoseKeyType.AKP -> {
            if (algorithm == null) throw SerializationException("An AKP key requires alg (RFC 9964 Section 3)")
            CoseKeyParams.AkpParams(bytes(-1) ?: throw SerializationException("An AKP key requires pub (label -1)"))
        }

        else -> null
    }
    return CoseKey(
        type = type,
        keyId = bytes(CoseKeyLabels.KID),
        algorithm = algorithm,
        operations = operations,
        baseIv = bytes(CoseKeyLabels.BASE_IV),
        keyParams = params,
    )
}

/** The common COSE_Key labels (RFC 9052 Section 7.1, Table 4). */
private object CoseKeyLabels {
    const val KTY = 1L
    const val KID = 2L
    const val ALG = 3L
    const val KEY_OPS = 4L
    const val BASE_IV = 5L
}

/** This `int / tstr` item as a [CoseIdentifier]; [what] names it in the exception. */
private fun CborView.identifier(what: String): CoseIdentifier = when (type) {
    CborRaw.Type.UNSIGNED_INT, CborRaw.Type.NEGATIVE_INT -> long().let {
        if (it !in Int.MIN_VALUE..Int.MAX_VALUE) throw SerializationException("COSE_Key $what $it is out of Int range")
        CoseIdentifier.Numeric(it.toInt())
    }

    CborRaw.Type.TEXT_STRING -> CoseIdentifier.Text(text())
    else -> throw SerializationException("COSE_Key $what is an int / tstr, not $type")
}
