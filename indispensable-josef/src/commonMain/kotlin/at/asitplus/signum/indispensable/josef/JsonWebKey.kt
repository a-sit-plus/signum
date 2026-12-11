@file:UseSerializers(JwsCertificateSerializer::class)

package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.PrimeFieldWeierstrassCurve
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.SpecializedPublicKey
import at.asitplus.signum.indispensable.requireBuiltIn
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import at.asitplus.signum.indispensable.io.ByteArrayBase64UrlSerializer
import at.asitplus.signum.indispensable.io.NonEmptyByteArrayListBase64Serializer
import at.asitplus.signum.indispensable.josef.io.JwsCertificateSerializer
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.internals.contentDeepEquals
import at.asitplus.signum.internals.contentDeepHashCode
import at.asitplus.signum.internals.sha256
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.symmetric.*
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.UseSerializers
import kotlinx.serialization.json.Json

/**
 * JSON Web Key as per [RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517#section-4).
 *
 * Note that the members are ordered lexicographically, as required for JWK Thumbprint calculation,
 * see [RFC7638 s3](https://www.rfc-editor.org/rfc/rfc7638.html#section-3)
 *
 * An unknown [type] or [curve] decodes to [JwkType.UNKNOWN] or [JwkCurve.UNKNOWN] and encodes back unchanged. Other
 * unknown values are not all kept (known limitations, see "Unknown Values" in the manual): members this class does not
 * model are dropped by [joseCompliantSerializer], and duplicate [keyOperations] merge. A key decoded and encoded again
 * therefore need not be the JWK that was received, and a key constructed with a `null` [type] encodes without the
 * required `kty`.
 */
@Serializable
data class JsonWebKey(
    /**
     * The "alg" (algorithm) parameter identifies the algorithm intended for
     * use with the key.  The values used should either be registered in the
     * IANA "JSON Web Signature and Encryption Algorithms" registry
     * established by JWA or be a value that contains a collision-resistant Name.
     * The "alg" value is a case-sensitive ASCII string.
     * Use of this member is OPTIONAL.
     */
    @SerialName("alg")
    val algorithm: JsonWebAlgorithm? = null,

    /**
     * The `crv` of an EC key ([RFC 7518 Section 6.2.1.1](https://www.rfc-editor.org/rfc/rfc7518#section-6.2.1.1)),
     * which [JwkCurve.toEcCurve] maps to its [ECCurve], or of an OKP key
     * ([RFC 8037 Section 2](https://www.rfc-editor.org/rfc/rfc8037#section-2)), which is a [JwkCurve.UNKNOWN].
     */
    @SerialName("crv")
    val curve: JwkCurve? = null,

    /**
     * Set for RSA keys only
     */
    @SerialName("e")
    @Serializable(with = ByteArrayBase64UrlSerializer::class)
    val e: ByteArray? = null,

    /**
     * Set for symmetric keys only
     */
    @SerialName("k")
    @Serializable(with = ByteArrayBase64UrlSerializer::class)
    val k: ByteArray? = null,

    /**
     * The "key_ops" (key operations) parameter identifies the operation(s)
     * for which the key is intended to be used.  The "key_ops" parameter is
     * intended for use cases in which public, private, or symmetric keys
     * may be present.
     */
    @SerialName("key_ops")
    val keyOperations: Set<String>? = null,

    /**
     * The "kid" (key ID) parameter is used to match a specific key.  This
     * is used, for instance, to choose among a set of keys within a JWK Set
     * during key rollover.  The structure of the "kid" value is
     * unspecified.  When "kid" values are used within a JWK Set, different
     * keys within the JWK Set SHOULD use distinct "kid" values.  (One
     * example in which different keys might use the same "kid" value is if
     * they have different "kty" (key type) values but are considered to be
     * equivalent alternatives by the application using them.)  The "kid"
     * value is a case-sensitive string.  Use of this member is OPTIONAL.
     * When used with JWS or JWE, the "kid" value is used to match a JWS or
     * JWE "kid" Header Parameter value.
     */
    @SerialName("kid")
    val keyId: String? = null,

    /**
     * The "kty" (key type) parameter identifies the cryptographic algorithm
     * family used with the key, such as "RSA" or "EC".  "kty" values should
     * either be registered in the IANA "JSON Web Key Types" registry
     * established by (JWA) or be a value that contains a Collision-Resistant
     * Name.  The "kty" value is a case-sensitive string.  This
     * member MUST be present in a JWK.
     */
    @SerialName("kty")
    val type: JwkType? = null,

    /**
     * Set for RSA keys only
     */
    @SerialName("n")
    @Serializable(with = ByteArrayBase64UrlSerializer::class)
    val n: ByteArray? = null,

    /**
     * Set for AKP keys only: the public key, in the format defined by [algorithm]
     * ([RFC 9964 Section 3](https://www.rfc-editor.org/rfc/rfc9964#section-3)).
     */
    @SerialName("pub")
    @Serializable(with = ByteArrayBase64UrlSerializer::class)
    val pub: ByteArray? = null,

    /**
     * The "use" (public key use) parameter identifies the intended use of
     * the public key.  The "use" parameter is employed to indicate whether
     * a public key is used for encrypting data or verifying the signature
     * on data.
     */
    @SerialName("use")
    val publicKeyUse: String? = null,

    /**
     * The x coordinate of an EC key, or the public key of an OKP key
     * ([RFC 8037 Section 2](https://www.rfc-editor.org/rfc/rfc8037#section-2)).
     */
    @SerialName("x")
    @Serializable(with = ByteArrayBase64UrlSerializer::class)
    val x: ByteArray? = null,

    /**
     * The "x5c" (X.509 certificate chain) parameter contains a chain of one
     * or more PKIX certificates (RFC5280).  The certificate chain is
     * represented as a JSON array of certificate value strings.  Each
     * string in the array is a base64-encoded (Section 4 of (RFC4648) --
     * not base64url-encoded) DER (ITU.X690.1994) PKIX certificate value.
     * The PKIX certificate containing the key value MUST be the first
     * certificate.  This MAY be followed by additional certificates, with
     * each subsequent certificate being the one used to certify the
     * previous one.  The key in the first certificate MUST match the public
     * key represented by other members of the JWK.  Use of this member is
     * OPTIONAL.
     */
    @SerialName("x5c")
    @Serializable(with = NonEmptyByteArrayListBase64Serializer::class)
    val certificateChain: List<ByteArray>? = null,

    /**
     * The "x5t" (X.509 certificate SHA-1 thumbprint) parameter is a
     * base64url-encoded SHA-1 thumbprint (a.k.a. digest) of the DER
     * encoding of an X.509 certificate (RFC5280).  Note that certificate
     * thumbprints are also sometimes known as certificate fingerprints.
     * The key in the certificate MUST match the public key represented by
     * other members of the JWK.  Use of this member is OPTIONAL.
     */
    @SerialName("x5t")
    @Serializable(with = ByteArrayBase64UrlSerializer::class)
    val certificateSha1Thumbprint: ByteArray? = null,

    /**
     * The "x5u" (X.509 URL) parameter is a URI (RFC3986) that refers to a
     * resource for an X.509 public key certificate or certificate chain
     * (RFC5280).  The identified resource MUST provide a representation of
     * the certificate or certificate chain that conforms to RFC 5280
     * (RFC5280) in PEM-encoded form, with each certificate delimited as
     * specified in Section 6.1 of RFC 4945 (RFC4945).  The key in the first
     * certificate MUST match the public key represented by other members of
     * the JWK.  The protocol used to acquire the resource MUST provide
     * integrity protection; an HTTP GET request to retrieve the certificate
     * MUST use TLS (RFC2818) (RFC5246); the identity of the server MUST be
     * validated, as per Section 6 of RFC 6125 (RFC6125).  Use of this
     * member is OPTIONAL.
     */
    @SerialName("x5u")
    val certificateUrl: String? = null,

    /**
     * The "x5t#S256" (X.509 certificate SHA-256 thumbprint) parameter is a
     * base64url-encoded SHA-256 thumbprint (a.k.a. digest) of the DER
     * encoding of an X.509 certificate (RFC5280).  Note that certificate
     * thumbprints are also sometimes known as certificate fingerprints.
     * The key in the certificate MUST match the public key represented by
     * other members of the JWK.  Use of this member is OPTIONAL.
     */
    @SerialName("x5t#S256")
    @Serializable(with = ByteArrayBase64UrlSerializer::class)
    val certificateSha256Thumbprint: ByteArray? = null,

    /**
     * Set for EC keys only
     */
    @SerialName("y")
    @Serializable(with = ByteArrayBase64UrlSerializer::class)
    val y: ByteArray? = null,
) : SpecializedPublicKey, SpecializedSymmetricKey {

    /**
     * The SHA-256 JWK Thumbprint ([RFC 7638](https://www.rfc-editor.org/rfc/rfc7638)) of this key as a URI
     * ([RFC 9278](https://www.rfc-editor.org/rfc/rfc9278)): `urn:ietf:params:oauth:jwk-thumbprint:sha-256:` followed
     * by the base64url-encoded digest. It hashes the required members only ([toMinimalJsonWebKey]), in their canonical
     * form, so the same key always has the same thumbprint, even if a sender pads its integers.
     *
     * Throws [IllegalArgumentException] for a key type without a defined set of required members (an unknown or
     * missing `kty`) and for a key that lacks one of its required members (RFC 7638 Section 3.2): `crv`, `x` and `y`
     * for EC, `n` and `e` for RSA, `k` for oct, `crv` and `x` for OKP, `alg` and `pub` for AKP.
     */
    val jwkThumbprint: String by lazy {
        val thumbprint = Json.encodeToString(toMinimalJsonWebKey())
            .encodeToByteArray().sha256().encodeToString(Base64UrlStrict)
        "urn:ietf:params:oauth:jwk-thumbprint:sha-256:${thumbprint}"
    }


    @Deprecated(
        "Use joseCompliantSerializer directly; to be removed in the next release",
        ReplaceWith("joseCompliantSerializer.encodeToString(this)", "at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer", "kotlinx.serialization.encodeToString")
    )
    fun serialize() = joseCompliantSerializer.encodeToString(this)

    val didEncoded: String? by lazy { catchingUnwrapped { toPublicKey().didEncoded }.getOrNull() }

    override fun toString(): String {
        return "JsonWebKey(curve=$curve," +
                " type=$type," +
                " keyId=$keyId," +
                " x=${x?.encodeToString(Base64UrlStrict)}," +
                " y=${y?.encodeToString(Base64UrlStrict)}," +
                " n=${n?.encodeToString(Base64UrlStrict)}," +
                " e=${e?.encodeToString(Base64UrlStrict)}," +
                " pub=${pub?.encodeToString(Base64UrlStrict)}," +
                " k=${k?.let { "<${it.size} bytes redacted>" }}," +
                " publicKeyUse=$publicKeyUse," +
                " keyOperations=$keyOperations," +
                " algorithm=$algorithm," +
                " certificateUrl=$certificateUrl," +
                " certificateChain=${certificateChain?.map { it.encodeToString(Base64UrlStrict) }}," +
                " certificateSha1Thumbprint=${certificateSha1Thumbprint?.encodeToString(Base64UrlStrict)}," +
                " certificateSha256Thumbprint=${certificateSha256Thumbprint?.encodeToString(Base64UrlStrict)})"
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as JsonWebKey

        if (curve != other.curve) return false
        if (type != other.type) return false
        if (keyId != other.keyId) return false
        if (x != null) {
            if (other.x == null) return false
            if (!x.contentEquals(other.x)) return false
        } else if (other.x != null) return false
        if (y != null) {
            if (other.y == null) return false
            if (!y.contentEquals(other.y)) return false
        } else if (other.y != null) return false
        if (n != null) {
            if (other.n == null) return false
            if (!n.contentEquals(other.n)) return false
        } else if (other.n != null) return false
        if (e != null) {
            if (other.e == null) return false
            if (!e.contentEquals(other.e)) return false
        } else if (other.e != null) return false
        if (k != null) {
            if (other.k == null) return false
            if (!k.contentEquals(other.k)) return false
        } else if (other.k != null) return false
        if (pub != null) {
            if (other.pub == null) return false
            if (!pub.contentEquals(other.pub)) return false
        } else if (other.pub != null) return false
        if (publicKeyUse != other.publicKeyUse) return false
        if (keyOperations != other.keyOperations) return false
        if (algorithm != other.algorithm) return false
        if (certificateUrl != other.certificateUrl) return false
        if (!certificateChain.contentDeepEquals(other.certificateChain)) return false
        if (certificateSha1Thumbprint != null) {
            if (other.certificateSha1Thumbprint == null) return false
            if (!certificateSha1Thumbprint.contentEquals(other.certificateSha1Thumbprint)) return false
        } else if (other.certificateSha1Thumbprint != null) return false
        if (certificateSha256Thumbprint != null) {
            if (other.certificateSha256Thumbprint == null) return false
            if (!certificateSha256Thumbprint.contentEquals(other.certificateSha256Thumbprint)) return false
        } else if (other.certificateSha256Thumbprint != null) return false

        return true
    }

    override fun hashCode(): Int {
        var result = curve?.hashCode() ?: 0
        result = 31 * result + (type?.hashCode() ?: 0)
        result = 31 * result + (keyId?.hashCode() ?: 0)
        result = 31 * result + (x?.contentHashCode() ?: 0)
        result = 31 * result + (y?.contentHashCode() ?: 0)
        result = 31 * result + (n?.contentHashCode() ?: 0)
        result = 31 * result + (e?.contentHashCode() ?: 0)
        result = 31 * result + (k?.contentHashCode() ?: 0)
        result = 31 * result + (pub?.contentHashCode() ?: 0)
        result = 31 * result + (publicKeyUse?.hashCode() ?: 0)
        result = 31 * result + (keyOperations?.hashCode() ?: 0)
        result = 31 * result + (algorithm?.hashCode() ?: 0)
        result = 31 * result + (certificateUrl?.hashCode() ?: 0)
        result = 31 * result + certificateChain.contentDeepHashCode()
        result = 31 * result + (certificateSha1Thumbprint?.contentHashCode() ?: 0)
        result = 31 * result + (certificateSha256Thumbprint?.contentHashCode() ?: 0)
        return result
    }

    /**
     * The public key of this JWK, decoded by the registered [JwkPublicKeyFormatProvider]s. The result retains this JWK
     * as its source representation, so [PublicKey.jsonWebKey] returns it unchanged, and carries its `kid` as [jwkId].
     *
     * @throws UnsupportedCryptoException if no provider decodes this key. A malformed key of a supported kind (e.g. an
     * EC key without `y`) is reported the same way, with the provider's exception as diagnostic.
     */
    override fun toPublicKey(): PublicKey = decodeJwkPublicKey(this)

    /**
     * @return a copy of this key with the minimal required members as listed in
     * [RFC7638 3.2](https://www.rfc-editor.org/rfc/rfc7638.html#section-3.2), for OKP keys in
     * [RFC 8037 Section 2](https://www.rfc-editor.org/rfc/rfc8037#section-2) (`crv`, `kty`, `x`), and for AKP
     * keys in [RFC 9964 Section 6](https://www.rfc-editor.org/rfc/rfc9964#section-6) (`alg`, `kty`, `pub`).
     * The members are canonical, as RFC 7518 requires and RFC 7638 hashes them: EC coordinates at the full length of a
     * coordinate of a known curve (RFC 7518 Section 6.2.1.2 and 6.2.1.3), RSA `n` and `e` without leading zero octets
     * (Base64urlUInt, RFC 7518 Section 2). Decoding a key accepts padded forms; this copy never has them.
     * @throws IllegalArgumentException for an unknown key type, an OKP key without `crv` or `x`, or an AKP key without
     * `alg` or `pub`
     */
    @Throws(Throwable::class)
    fun toMinimalJsonWebKey(): JsonWebKey =
        when (type) {
            JwkType.EC -> {
                val curve = requireNotNull(curve) { "An EC key requires crv" }
                val length = catchingUnwrapped { (curve.toEcCurve() as? PrimeFieldWeierstrassCurve)?.coordinateLength?.bytes?.toInt() }
                    .getOrNull()
                JsonWebKey(
                    type = JwkType.EC,
                    curve = curve,
                    x = requireNotNull(x) { "An EC key requires x" }.toCoordinateLength(length),
                    y = requireNotNull(y) { "An EC key requires y" }.toCoordinateLength(length),
                )
            }
            JwkType.RSA -> JsonWebKey(
                type = JwkType.RSA,
                n = requireNotNull(n) { "An RSA key requires n" }.withoutLeadingZeros(),
                e = requireNotNull(e) { "An RSA key requires e" }.withoutLeadingZeros(),
            )
            JwkType.SYM -> JsonWebKey(type = JwkType.SYM, k = requireNotNull(k) { "A symmetric key requires k" })
            JwkType.OKP -> JsonWebKey(
                type = JwkType.OKP,
                curve = requireNotNull(curve) { "An OKP key requires crv" },
                x = requireNotNull(x) { "An OKP key requires x" },
            )
            JwkType.AKP -> JsonWebKey(
                algorithm = requireNotNull(algorithm) { "An AKP key requires alg" },
                type = JwkType.AKP,
                pub = requireNotNull(pub) { "An AKP key requires pub" },
            )
            else -> throw IllegalArgumentException("Illegal key type")
        }

    /**
     * Contains convenience functions
     */
    companion object {

        @Deprecated(
            "Use joseCompliantSerializer directly; to be removed in the next release",
            ReplaceWith("joseCompliantSerializer.decodeFromString<JsonWebKey>(it)", "at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer", "kotlinx.serialization.decodeFromString")
        )
        @Throws(Throwable::class)
        fun deserialize(it: String): JsonWebKey =
            joseCompliantSerializer.decodeFromString<JsonWebKey>(it)

        /**
         * The JWK of the public key in the DID [input]. Its `kid` is the key's canonical did:key ([PublicKey.didEncoded],
         * base58btc), followed by `#` and the key's own identifier if [input] has a fragment. So every spelling that
         * [PublicKey.fromDid] accepts for a key gives the same `kid`.
         */
        @Throws(Throwable::class)
        fun fromDid(input: String): JsonWebKey {
            val key = PublicKey.fromDid(input)
            val did = key.didEncoded
            return key.jsonWebKey.copy(keyId = if ('#' in input) "$did#${did.substringAfter("did:key:")}" else did)
        }

        /**
         * The JWK of the EC public key with the coordinates [x] and [y] on [curve].
         *
         * @throws UnsupportedCryptoException for a [JwkCurve.UNKNOWN] curve
         */
        @Throws(Throwable::class)
        fun fromCoordinates(curve: JwkCurve, x: ByteArray, y: ByteArray): JsonWebKey =
            EcdsaPublicKey.fromUncompressed(curve.toEcCurve().requireBuiltIn(), x, y).jsonWebKey
    }

    /**
     * Transforms this JsonWebKey into a [SymmetricKey] if an algorithm mapping exists.
     * Note: for [JweEncryption], see [JweEncryption.symmetricKeyFromJsonWebKeyBytes].
     * Supported algorithms are:
     * * [SymmetricEncryptionAlgorithm.AES.GCM]
     * * [SymmetricEncryptionAlgorithm.AES.WRAP]
     *
     */
    override fun toSymmetricKey(): SymmetricKey<*> {
        require(algorithm is JweAlgorithm.Symmetric) { "Not a symmetric JweAlgorithm" }
        require(k != null) { "key bytes not present" }
        return when (val alg = algorithm.algorithm) {
            is SymmetricEncryptionAlgorithm.AES.GCM -> alg.keyFrom(k)
            is SymmetricEncryptionAlgorithm.AES.WRAP.RFC3394 -> alg.keyFrom(k)
            else -> throw IllegalArgumentException("Unsupported algorithm $algorithm")
        }
    }
}

/**
 * Converts this symmetric key to a [JsonWebKey] with the `kid` [keyId] and the `key_ops` [includedOps]; with no
 * [includedOps], the key has no `key_ops`.
 *
 * [algorithm] is the key's `alg`, passed by name. It defaults to the JWE key wrapping algorithm of a built-in AES key
 * wrap or AES-GCM key (`A128KW`…`A256KW`, `A128GCMKW`…`A256GCMKW`).
 *
 * @throws UnsupportedCryptoException if no [algorithm] is passed and the key's algorithm has no built-in JWE key
 * wrapping identifier
 */
@SecretExposure
@Throws(Throwable::class)
fun SymmetricKey<*>.toJsonWebKey(
    keyId: String? = this.jwkId,
    vararg includedOps: String,
    algorithm: JweAlgorithm.Symmetric = this.algorithm.builtInJweKwAlgorithm(),
): JsonWebKey =
    JsonWebKey(
        k = jsonWebKeyBytes,
        type = JwkType.SYM,
        keyId = keyId,
        algorithm = algorithm,
        keyOperations = includedOps.toSet().ifEmpty { null },
    )

/**
 * The secret bytes of this symmetric key as a JWK `k` member: the MAC key followed by the encryption key for keys with
 * a dedicated MAC key, the secret key otherwise.
 */
@SecretExposure
val SymmetricKey<*>.jsonWebKeyBytes
    get() =
        when (hasDedicatedMacKey()) {
            true -> macKey + encryptionKey
            false -> secretKey
        }

/**
 * Converts a [PublicKey] to a [JsonWebKey] with [keyId] as `kid`: [jsonWebKey] with its `kid` replaced.
 * @throws UnsupportedCryptoException if no [JwkPublicKeyFormatProvider] encodes this key
 */
@Deprecated(
    "Use the JWK representation jsonWebKey, which retains the JWK a key was decoded from; set kid with copy",
    ReplaceWith("jsonWebKey.copy(keyId = keyId)", "at.asitplus.signum.indispensable.josef.jsonWebKey")
)
fun PublicKey.toJsonWebKey(keyId: String? = this.jwkId): JsonWebKey = jsonWebKey.copy(keyId = keyId)


private const val JWK_ID = "jwkIdentifier"

/**
 * Holds [JsonWebKey.keyId] when transforming a [JsonWebKey] to a [PublicKey]
 */
var PublicKey.jwkId: String?
    get() = additionalProperties[JWK_ID]
    set(value) {
        value?.also { additionalProperties[JWK_ID] = value } ?: additionalProperties.remove(JWK_ID)
    }

/**
 * Holds [JsonWebKey.keyId] when transforming a [JsonWebKey] to a [PublicKey]
 */
var SymmetricKey<*>.jwkId: String?
    get() = additionalProperties[JWK_ID]
    set(value) {
        value?.also { additionalProperties[JWK_ID] = value } ?: additionalProperties.remove(JWK_ID)
    }

/** The unsigned integer without leading zero octets, keeping one octet for zero (Base64urlUInt, RFC 7518 Section 2). */
private fun ByteArray.withoutLeadingZeros(): ByteArray {
    val first = indexOfFirst { it != 0.toByte() }
    return when {
        first == 0 || isEmpty() -> this
        first < 0 -> byteArrayOf(0)
        else -> copyOfRange(first, size)
    }
}

/**
 * The coordinate left-padded or stripped to [length] octets. Unchanged if [length] is unknown or if the value does not
 * fit, since such a key does not decode anyway.
 */
private fun ByteArray.toCoordinateLength(length: Int?): ByteArray {
    if (length == null || size == length) return this
    val value = withoutLeadingZeros()
    return if (value.size > length) this else ByteArray(length - value.size) + value
}
