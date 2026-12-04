@file:Suppress("SERIALIZER_TYPE_INCOMPATIBLE")
@file:OptIn(SignumInternals::class)

package at.asitplus.signum.indispensable.josef

import at.asitplus.nonFatalOrThrow
import at.asitplus.signum.Enumeration
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.*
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
import at.asitplus.signum.providerEntries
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
     * Additional values are made known by a [JwsSignatureAlgorithmProvider] listing them in
     * [JwsSignatureAlgorithmProvider.knownJwsAlgorithms]. Values are compared by identity: store each value once
     * (e.g. in its provider object) and hand out that instance.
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

            companion object : Enumeration<EC> {
                /** The built-in ECDSA algorithms. A static set: providers contribute to [Signature.entries] only. */
                override val entries: Set<EC> by lazy {
                    setOf(
                        ES256,
                        ES384,
                        ES512,
                    )
                }
            }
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

            companion object : Enumeration<RSA> {
                /** The built-in RSA algorithms. A static set: providers contribute to [Signature.entries] only. */
                override val entries: Set<RSA> by lazy {
                    setOf(
                        PS256,
                        PS384,
                        PS512,
                        RS256,
                        RS384,
                        RS512,
                        NON_JWS_SHA1_WITH_RSA,
                    )
                }
            }

        }

        /** The digest of [algorithm], if any. */
        @Deprecated(
            "Use the algorithm's pre-hashed signature format",
            ReplaceWith("algorithm.preHashedSignatureFormat")
        )
        val digest: Digest?
            get() = algorithm.preHashedSignatureFormat

        override fun toString() = "JwsAlgorithm.Signature(identifier=$identifier, algorithm=$algorithm)"

        companion object : Enumeration<Signature> {
            /**
             * Currently known JWS signature algorithms, as contributed by registered
             * [JwsSignatureAlgorithmProvider]s (newest provider first).
             *
             * Values whose identifier belongs to a family that is not provider-based (MAC and JWE algorithms) are
             * excluded, so that decoding and [toJwsAlgorithm] agree. Computed on each access.
             */
            override val entries: Set<Signature>
                get() {
                    Signum.installJosef()
                    val excluded = nonProviderizedJwaIdentifiers
                    return providerEntries<JwsSignatureAlgorithmProvider, _> { knownJwsAlgorithms }
                        .filterTo(LinkedHashSet()) { it.identifier !in excluded }
                }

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

        companion object : Enumeration<MAC> {
            /** The built-in MAC algorithms. A static set: MAC algorithms are not provider-based. */
            override val entries: Set<MAC> by lazy {
                setOf(
                    HS256,
                    HS384,
                    HS512,
                    UNOFFICIAL_HS1,
                )
            }
        }
    }

    companion object : Enumeration<JwsAlgorithm> {
        /**
         * Currently known JWS algorithms: [MAC.entries] first (they cannot be shadowed), then [Signature.entries].
         * Computed on each access.
         */
        override val entries: Set<JwsAlgorithm>
            get() = LinkedHashSet<JwsAlgorithm>(MAC.entries).apply { addAll(Signature.entries) }
    }
}

/**
 * Identifiers of the JOSE algorithm families that are not provider-based (JWS MAC and JWE algorithms). Signature
 * providers cannot claim them.
 */
internal val nonProviderizedJwaIdentifiers: Set<String> by lazy {
    (JwsAlgorithm.MAC.entries.map { it.identifier } + JweAlgorithm.entries.map { it.identifier }).toSet()
}

/**
 * Serializes a [JwsAlgorithm] as its identifier. Decoding searches [JwsAlgorithm.entries] and throws
 * [SerializationException] for an unknown identifier ([RFC 7515 Section 4.1.1](https://www.rfc-editor.org/rfc/rfc7515#section-4.1.1)).
 */
object JwsAlgorithmSerializer : KSerializer<JwsAlgorithm> {

    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("JwsAlgorithmSerializer", PrimitiveKind.STRING)

    override fun serialize(encoder: Encoder, value: JwsAlgorithm) =
        JwaSerializer.serialize(encoder, value)

    override fun deserialize(decoder: Decoder): JwsAlgorithm {
        val decoded = decoder.decodeString()
        return JwsAlgorithm.entries.firstOrNull { it.identifier == decoded }
            ?: throw SerializationException("Unsupported JWS algorithm: $decoded")
    }
}

/**
 * Maps this algorithm to its JWS signature algorithm.
 *
 * Providers add identifiers, but never change the identifier an already mapped algorithm encodes to:
 * - Curveless ECDSA with SHA-256, SHA-384 or SHA-512 maps to `ES256`, `ES384` or `ES512` by digest
 *   ([RFC 7518 Section 3.4](https://www.rfc-editor.org/rfc/rfc7518#section-3.4)).
 * - Otherwise, the identifier is that of the first value whose `algorithm` equals this one, searching the built-in
 *   values first and then the values of the other registered [JwsSignatureAlgorithmProvider]s, oldest registration
 *   first.
 *
 * The value returned is what decoding that identifier yields (the first match in [JwsAlgorithm.Signature.entries]),
 * since only the identifier goes on the wire. A provider registered later can therefore shadow a built-in
 * identifier such as `ES256`.
 *
 * Note that a curveless SHA-256 ECDSA algorithm maps to `ES256` regardless of the key's curve; signer selection
 * then rejects keys that are not on P-256.
 *
 * @throws UnsupportedCryptoException if there is no identifier for this algorithm, or if the value decoding the
 * identifier yields is not cryptographically equal to this algorithm or does not admit its required curve.
 */
@Throws(Throwable::class)
fun SignatureAlgorithm.toJwsAlgorithm(): JwsAlgorithm.Signature {
    Signum.installJosef()
    val identifier = jwsIdentifier()
        ?: throw UnsupportedCryptoException("$this has no JWS algorithm identifier")
    val value = JwsAlgorithm.Signature.entries.firstOrNull { it.identifier == identifier }
        ?: throw UnsupportedCryptoException("JWS algorithm $identifier is not known")
    if (!value.algorithm.equalsCryptographically(this))
        throw UnsupportedCryptoException("JWS algorithm $identifier denotes ${value.algorithm}, not $this")
    if (this is EcdsaAlgorithm) {
        val requiredCurve = this.requiredCurve
        if (requiredCurve != null && (value.algorithm as? EcdsaAlgorithm)?.matchesRequiredCurve(requiredCurve) != true)
            throw UnsupportedCryptoException("JWS algorithm $identifier does not admit $requiredCurve, which $this requires")
    }
    return value
}

private fun SignatureAlgorithm.jwsIdentifier(): String? {
    if (this is EcdsaAlgorithm && requiredCurve == null) when (digest) {
        Digest.SHA256 -> return JwsAlgorithm.Signature.EC.ES256.identifier
        Digest.SHA384 -> return JwsAlgorithm.Signature.EC.ES384.identifier
        Digest.SHA512 -> return JwsAlgorithm.Signature.EC.ES512.identifier
        else -> {}
    }
    val excluded = nonProviderizedJwaIdentifiers
    val others = jwsSignatureProviders.toList().asReversed().filter { it !== IndispensableJwsSignatureAlgorithms }
    for (provider in listOf(IndispensableJwsSignatureAlgorithms) + others) {
        val known = try {
            provider.knownJwsAlgorithms.toList()
        } catch (failure: Throwable) {
            val _ = failure.nonFatalOrThrow()
            continue
        }
        known.firstOrNull { it.identifier !in excluded && it.algorithm == this }?.let { return it.identifier }
    }
    return null
}

/** Finds the matching JWS algorithm for this HMAC. Throws [UnsupportedCryptoException] if there is none. */
@Throws(Throwable::class)
fun MessageAuthenticationCode.toJwsAlgorithm(): JwsAlgorithm =
    when (this) {
        HMAC.SHA1 -> UNOFFICIAL_HS1
        HMAC.SHA256 -> JwsAlgorithm.MAC.HS256
        HMAC.SHA384 -> JwsAlgorithm.MAC.HS384
        HMAC.SHA512 -> JwsAlgorithm.MAC.HS512
        else -> throw UnsupportedCryptoException("$this has no JWS equivalent")
    }

/** Tries to find a matching JWS algorithm.*/
@Throws(Throwable::class)
fun SpecializedMessageAuthenticationCode.toJwsAlgorithm() =
    this.algorithm.toJwsAlgorithm()

/** Tries to find a matching JWS algorithm. See [SignatureAlgorithm.toJwsAlgorithm]. */
@Throws(Throwable::class)
fun SpecializedSignatureAlgorithm.toJwsAlgorithm() =
    this.algorithm.toJwsAlgorithm()
