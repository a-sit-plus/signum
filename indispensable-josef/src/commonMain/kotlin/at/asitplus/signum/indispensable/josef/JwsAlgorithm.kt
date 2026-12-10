@file:Suppress("SERIALIZER_TYPE_INCOMPATIBLE")
@file:OptIn(SignumInternals::class)

package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.nonFatalOrThrow
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.SignumEncodingHelpers.encodeWith
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.WellKnownDigest.Companion.SHA256
import at.asitplus.signum.indispensable.digest.WellKnownDigest.Companion.SHA384
import at.asitplus.signum.indispensable.digest.WellKnownDigest.Companion.SHA512
import at.asitplus.signum.indispensable.josef.JwsAlgorithm.MAC.UNOFFICIAL_HS1
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCode
import at.asitplus.signum.indispensable.mac.SpecializedMessageAuthenticationCode
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SpecializedSignatureAlgorithm
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder


/**
 * A JWS algorithm identifier, as used in the `alg` header parameter
 * ([RFC 7515 Section 4.1.1](https://www.rfc-editor.org/rfc/rfc7515#section-4.1.1)), registered in the IANA
 * "JSON Web Signature and Encryption Algorithms" registry ([RFC 7518 Section 7.1](https://www.rfc-editor.org/rfc/rfc7518#section-7.1)).
 *
 * Signature algorithms ([Signature]) are contributed by registered [JwsSignatureAlgorithmProvider]s; MAC algorithms
 * ([MAC]) are a fixed set. Values are compared by identity.
 */
@Serializable(with = JwsAlgorithmSerializer::class)
abstract class JwsAlgorithm internal constructor(override val identifier: String) :
    JsonWebAlgorithm {

    /**
     * A JWS signature algorithm: the [identifier] that goes on the wire and the [algorithm] it denotes.
     *
     * Additional values are made known by a [JwsSignatureAlgorithmProvider] that returns them from
     * [JwsSignatureAlgorithmProvider.decodeFromJws]. Values are compared by identity: store each value once
     * (e.g. in its provider object) and hand out that instance.
     *
     * There is no list of all signature algorithms: registered providers can add any identifier.
     */
    @Serializable(with = JwsAlgorithmSerializer::class)
    open class Signature(identifier: String, override val algorithm: SignatureAlgorithm) :
        JwsAlgorithm(identifier),
        SpecializedSignatureAlgorithm {

        /** The built-in ECDSA algorithms of [RFC 7518 Section 3.4](https://www.rfc-editor.org/rfc/rfc7518#section-3.4). */
        abstract class EC internal constructor(identifier: String, override val algorithm: EcdsaAlgorithm) :
            Signature(identifier, algorithm) {
            @Serializable(with = JwsAlgorithmSerializer::class)
            data object ES256 : EC("ES256", EcdsaAlgorithm(SHA256, ECCurve.SECP_256_R_1))

            @Serializable(with = JwsAlgorithmSerializer::class)
            data object ES384 : EC("ES384", EcdsaAlgorithm(SHA384, ECCurve.SECP_384_R_1))

            @Serializable(with = JwsAlgorithmSerializer::class)
            data object ES512 : EC("ES512", EcdsaAlgorithm(SHA512, ECCurve.SECP_521_R_1))

            /** The curve to create signatures on.
             * This is fixed by RFC7518, as opposed to X.509 where other combinations are possible. */
            val ecCurve: ECCurve
                get() = this.algorithm.requiredCurve!!

            companion object
        }

        /** The built-in RSA algorithms of [RFC 7518 Section 3.3 and 3.5](https://www.rfc-editor.org/rfc/rfc7518#section-3.3), plus `RS1`. */
        abstract class RSA internal constructor(identifier: String, override val algorithm: RsaAlgorithm) :
            Signature(identifier, algorithm) {

            @Serializable(with = JwsAlgorithmSerializer::class)
            data object PS256 : RSA("PS256", RsaAlgorithm.withSHA256andPSSPadding)

            @Serializable(with = JwsAlgorithmSerializer::class)
            data object PS384 : RSA("PS384", RsaAlgorithm.withSHA384andPSSPadding)

            @Serializable(with = JwsAlgorithmSerializer::class)
            data object PS512 : RSA("PS512", RsaAlgorithm.withSHA512andPSSPadding)


            @Serializable(with = JwsAlgorithmSerializer::class)
            data object RS256 : RSA("RS256", RsaAlgorithm.withSHA256andPKCS1Padding)

            @Serializable(with = JwsAlgorithmSerializer::class)
            data object RS384 : RSA("RS384", RsaAlgorithm.withSHA384andPKCS1Padding)

            @Serializable(with = JwsAlgorithmSerializer::class)
            data object RS512 : RSA("RS512", RsaAlgorithm.withSHA512andPKCS1Padding)

            /** The one exception, which is not a valid JWS algorithm identifier */

            @Serializable(with = JwsAlgorithmSerializer::class)
            data object NON_JWS_SHA1_WITH_RSA : RSA(
                "RS1", RsaAlgorithm(
                    RsaAlgorithm.Parameters.Pkcs1Padded(
                        Digest.SHA1
                    )
                )
            )

            companion object

        }

        /** The digest of [algorithm], if any. */
        @Deprecated(
            "Use the algorithm's pre-hashed signature format",
            ReplaceWith("algorithm.preHashedSignatureFormat")
        )
        val digest: Digest?
            get() = algorithm.preHashedSignatureFormat

        override fun toString() = "JwsAlgorithm.Signature(identifier=$identifier, algorithm=$algorithm)"

        companion object {
            // Getters, not stored fields: on the JVM, touching a data object first initializes its superclasses,
            // which constructs this companion while the data objects are still null. A stored alias would capture
            // that null for the rest of the process.
            //convenience
            val ES256: EC get() = EC.ES256
            val ES384: EC get() = EC.ES384
            val ES512: EC get() = EC.ES512
            val RS256: RSA get() = RSA.RS256
            val RS384: RSA get() = RSA.RS384
            val RS512: RSA get() = RSA.RS512
            val PS256: RSA get() = RSA.PS256
            val PS384: RSA get() = RSA.PS384
            val PS512: RSA get() = RSA.PS512
            val NON_JWS_SHA1_WITH_RSA: RSA get() = RSA.NON_JWS_SHA1_WITH_RSA
        }

    }

    /** The JWS MAC algorithms of [RFC 7518 Section 3.2](https://www.rfc-editor.org/rfc/rfc7518#section-3.2), plus `H1`. */
    @Serializable(with = JwsAlgorithmSerializer::class)
    abstract class MAC internal constructor(identifier: String, override val algorithm: MessageAuthenticationCode) :
        JwsAlgorithm(identifier), SpecializedMessageAuthenticationCode {

        @Serializable(with = JwsAlgorithmSerializer::class)
        data object HS256 : MAC("HS256", HMAC.SHA256)

        @Serializable(with = JwsAlgorithmSerializer::class)
        data object HS384 : MAC("HS384", HMAC.SHA384)

        @Serializable(with = JwsAlgorithmSerializer::class)
        data object HS512 : MAC("HS512", HMAC.SHA512)

        @Serializable(with = JwsAlgorithmSerializer::class)
        data object UNOFFICIAL_HS1 : MAC("H1", HMAC.SHA1)

        companion object {
            /** The MAC algorithm with [identifier], or `null`. */
            internal fun decodeOrNull(identifier: String): MAC? = when (identifier) {
                HS256.identifier -> HS256
                HS384.identifier -> HS384
                HS512.identifier -> HS512
                UNOFFICIAL_HS1.identifier -> UNOFFICIAL_HS1
                else -> null
            }
        }
    }

    companion object
}

/**
 * Whether [identifier] belongs to a JOSE algorithm family that is not provider-based (JWS MAC and JWE algorithms).
 * These are decoded before any signature provider is asked, so signature providers cannot shadow them.
 */
internal fun isFixedJwaIdentifier(identifier: String): Boolean =
    JwsAlgorithm.MAC.decodeOrNull(identifier) != null || JweAlgorithm.decodeOrNull(identifier) != null

/**
 * Decodes the JWS signature algorithm [identifier] through the registered [JwsSignatureAlgorithmProvider]s, newest
 * first ([JwsSignatureAlgorithmProvider.decodeFromJws]).
 *
 * @throws UnsupportedCryptoException if [identifier] is a JWS MAC or JWE algorithm, or no provider decodes it
 */
@Throws(UnsupportedCryptoException::class)
internal fun decodeJwsSignatureAlgorithm(identifier: String): JwsAlgorithm.Signature {
    if (isFixedJwaIdentifier(identifier))
        throw UnsupportedCryptoException("$identifier is a JWS MAC or JWE algorithm, not a JWS signature algorithm")
    return jwsSignatureProviders.get(identifier) { id ->
        decodeFromJws(id)?.also {
            require(it.identifier == id) { "decodeFromJws($id) returned a value with identifier ${it.identifier}" }
        }
    }
}

/** [decodeJwsSignatureAlgorithm], or `null` if no provider decodes [identifier]. */
internal fun decodeJwsSignatureAlgorithmOrNull(identifier: String): JwsAlgorithm.Signature? =
    try { decodeJwsSignatureAlgorithm(identifier) } catch (_: UnsupportedCryptoException) { null }

/** Decodes a JWS `alg`: the fixed MAC algorithms first, then the signature providers. `null` if unknown. */
internal fun decodeJwsAlgorithmOrNull(identifier: String): JwsAlgorithm? =
    JwsAlgorithm.MAC.decodeOrNull(identifier) ?: decodeJwsSignatureAlgorithmOrNull(identifier)

/**
 * Whether some registered [JwsSignatureAlgorithmProvider] decodes the identifier of [value] to [value] itself: a
 * genuine value, even if a newer provider shadows its identifier.
 */
internal fun isRegisteredJwsSignatureAlgorithm(value: JwsAlgorithm.Signature): Boolean =
    !isFixedJwaIdentifier(value.identifier) && jwsSignatureProviders.any { provider ->
        try {
            provider.decodeFromJws(value.identifier) === value
        } catch (failure: Throwable) {
            val _ = failure.nonFatalOrThrow()
            false
        }
    }

/**
 * Serializes a [JwsAlgorithm] as its identifier. Decoding yields the MAC algorithm with that identifier or, for any
 * other identifier, the value of the newest [JwsSignatureAlgorithmProvider] that decodes it
 * ([JwsSignatureAlgorithmProvider.decodeFromJws]). An identifier nobody decodes throws [SerializationException]
 * ([RFC 7515 Section 4.1.1](https://www.rfc-editor.org/rfc/rfc7515#section-4.1.1)).
 */
object JwsAlgorithmSerializer : KSerializer<JwsAlgorithm> {

    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("JwsAlgorithmSerializer", PrimitiveKind.STRING)

    override fun serialize(encoder: Encoder, value: JwsAlgorithm) =
        JwaSerializer.serialize(encoder, value)

    override fun deserialize(decoder: Decoder): JwsAlgorithm {
        val decoded = decoder.decodeString()
        return decodeJwsAlgorithmOrNull(decoded)
            ?: throw SerializationException("Unsupported JWS algorithm: $decoded")
    }
}

/**
 * Maps this algorithm to the JWS signature algorithm its signers emit: its JWS representation.
 *
 * Resolved like decoding, newest provider first: the registered [JwsSignatureAlgorithmProvider]s are asked through
 * [JwsSignatureAlgorithmProvider.encodeToJws], and the first one claiming this algorithm determines the identifier.
 * A `null` result or a non-fatal failure lets the next provider try. The built-in provider claims ECDSA without a
 * required curve as `ES256`, `ES384` or `ES512` by digest
 * ([RFC 7518 Section 3.4](https://www.rfc-editor.org/rfc/rfc7518#section-3.4)), and any other algorithm as the
 * built-in value whose `algorithm` equals it.
 *
 * The value returned is what decoding the claimed identifier yields (the newest provider's
 * [JwsSignatureAlgorithmProvider.decodeFromJws]), since only the identifier goes on the wire. A provider registered later can
 * therefore shadow a built-in identifier such as `ES256` for decoding and encoding alike.
 *
 * Note that a curveless SHA-256 ECDSA algorithm maps to `ES256` regardless of the key's curve; signer selection
 * then rejects keys that are not on P-256.
 *
 * @throws UnsupportedCryptoException if no provider claims this algorithm, if the claimed identifier is not a known
 * JWS signature algorithm, or if the value decoding it yields is not cryptographically equal to this algorithm or
 * does not admit its required curve.
 */
@Throws(Throwable::class)
fun SignatureAlgorithm.toJwsAlgorithm(): JwsAlgorithm.Signature {
    Signum.installJosef()
    val identifier = encodeWith<JwsSignatureAlgorithmProvider, JwsAlgorithm.Signature, SignatureAlgorithm> {
        encodeToJws(it)
    }.identifier
    val value = decodeJwsSignatureAlgorithmOrNull(identifier)
        ?: throw UnsupportedCryptoException("JWS algorithm $identifier, claimed for $this, is not a known JWS signature algorithm")
    if (!value.algorithm.equalsCryptographically(this))
        throw UnsupportedCryptoException("JWS algorithm $identifier denotes ${value.algorithm}, not $this")
    if (this is EcdsaAlgorithm) {
        val requiredCurve = this.requiredCurve
        if (requiredCurve != null && (value.algorithm as? EcdsaAlgorithm)?.matchesRequiredCurve(requiredCurve) != true)
            throw UnsupportedCryptoException("JWS algorithm $identifier does not admit $requiredCurve, which $this requires")
    }
    return value
}

/**
 * The JWS MAC algorithm of this HMAC ([RFC 7518 Section 3.2](https://www.rfc-editor.org/rfc/rfc7518#section-3.2)).
 *
 * @throws UnsupportedCryptoException if its digest has no JWS identifier
 */
@Throws(Throwable::class)
fun HMAC.toJwsAlgorithm(): JwsAlgorithm.MAC =
    when (this) {
        HMAC.SHA1 -> UNOFFICIAL_HS1
        HMAC.SHA256 -> JwsAlgorithm.MAC.HS256
        HMAC.SHA384 -> JwsAlgorithm.MAC.HS384
        HMAC.SHA512 -> JwsAlgorithm.MAC.HS512
        else -> throw UnsupportedCryptoException("$this has no JWS equivalent")
    }

/**
 * The JWS MAC algorithm of [SpecializedMessageAuthenticationCode.algorithm]. See [HMAC.toJwsAlgorithm].
 *
 * @throws UnsupportedCryptoException if it is not an HMAC with a JWS identifier
 */
@Throws(Throwable::class)
fun SpecializedMessageAuthenticationCode.toJwsAlgorithm(): JwsAlgorithm.MAC =
    when (val mac = this.algorithm) {
        is HMAC -> mac.toJwsAlgorithm()
        else -> throw UnsupportedCryptoException("$mac has no JWS equivalent")
    }

/** Tries to find a matching JWS algorithm. See [SignatureAlgorithm.toJwsAlgorithm]. */
@Throws(Throwable::class)
fun SpecializedSignatureAlgorithm.toJwsAlgorithm() =
    this.algorithm.toJwsAlgorithm()
