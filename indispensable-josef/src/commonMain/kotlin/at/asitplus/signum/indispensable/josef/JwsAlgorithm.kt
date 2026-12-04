@file:Suppress("SERIALIZER_TYPE_INCOMPATIBLE")
@file:OptIn(SignumInternals::class)

package at.asitplus.signum.indispensable.josef

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.providerEntries
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.josef.JwsAlgorithm.MAC.UNOFFICIAL_HS1
import at.asitplus.signum.Enumeration
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.WellKnownDigest.Companion.SHA256
import at.asitplus.signum.indispensable.digest.WellKnownDigest.Companion.SHA384
import at.asitplus.signum.indispensable.digest.WellKnownDigest.Companion.SHA512
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCode
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.mac.SpecializedMessageAuthenticationCode
import at.asitplus.signum.indispensable.sign.SpecializedSignatureAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder


/**
 * Since we support only JWS algorithms (with one exception), this class is called what it's called.
 *
 * Third parties add signature algorithms through [Signature.Custom] and a [JwsAlgorithmProvider].
 */
@Serializable(with = JwsAlgorithmSerializer::class)
sealed class JwsAlgorithm(override val identifier: String) :
    JsonWebAlgorithm {

    @Serializable(with = JwsAlgorithmSerializer::class)
    sealed class Signature(identifier: String) :
        JwsAlgorithm(identifier),
        SpecializedSignatureAlgorithm {

        sealed class EC(identifier: String, override val algorithm: EcdsaAlgorithm) : Signature(identifier) {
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
                // Cached because this set is static (closed) and never changes at runtime.
                override val entries: Set<EC> by lazy {
                    setOf(
                        ES256,
                        ES384,
                        ES512,
                    )
                }
            }
        }

        sealed class RSA(identifier: String, override val algorithm: RsaAlgorithm) : Signature(identifier) {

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
            data object NON_JWS_SHA1_WITH_RSA : RSA("RS1", RsaAlgorithm(
                RsaAlgorithm.Parameters.Pkcs1Padded(
                Digest.SHA1))
            )
            companion object : Enumeration<RSA> {
                // Cached: static (closed) set.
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


        /**
         * A signature algorithm which is not built into Signum, identified in `alg` by [identifier].
         *
         * Subclass or instantiate it, and contribute it through a [JwsAlgorithmProvider]: this makes it known to
         * [JwsAlgorithm.entries], to deserialization, to [toJwsAlgorithm] and to the typed JWS views.
         * Instances are equal if their [identifier]s are equal.
         *
         * [identifier] should be registered in the IANA "JSON Web Signature and Encryption Algorithms" registry, or be
         * a collision-resistant name (RFC 7515 Section 4.1.1). Contributions using the identifier of a built-in JWS or
         * JWE algorithm are ignored.
         */
        @Serializable(with = JwsAlgorithmSerializer::class)
        open class Custom(identifier: String, final override val algorithm: SignatureAlgorithm) : Signature(identifier) {
            final override fun equals(other: Any?) = this === other || (other is Custom && identifier == other.identifier)
            final override fun hashCode() = identifier.hashCode()
            override fun toString() = identifier
        }

        /** The digest of [algorithm], or `null` if it has no separate digest (or does not tell). */
        open val digest: Digest?
            get() = when (val algorithm = algorithm) {
                is EcdsaAlgorithm -> algorithm.digest
                is RsaAlgorithm -> algorithm.digest
                else -> null
            }

        companion object : Enumeration<Signature> {
            /** Currently known signature algorithms: built-ins plus those contributed by registered [JwsAlgorithmProvider]s. */
            override val entries: Set<Signature>
                get() = EC.entries + RSA.entries +
                        providerEntries<JwsAlgorithmProvider, Signature> { jwsAlgorithms }
                            .filterNot { it.usesBuiltInIdentifier() }
            //convenience
            val ES256 = EC.ES256
            val ES384 = EC.ES384
            val ES512 = EC.ES512
            val RS256 = RSA.RS256
            val RS384 = RSA.RS384
            val RS512 = RSA.RS512
            val PS256 = RSA.PS256
            val PS384 = RSA.PS384
            val PS512 = RSA.PS512
            val NON_JWS_SHA1_WITH_RSA = RSA.NON_JWS_SHA1_WITH_RSA
        }

    }

    @Serializable(with = JwsAlgorithmSerializer::class)
    sealed class MAC(identifier: String, override val algorithm: MessageAuthenticationCode) :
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
            // Cached: static (closed) set.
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
        /** Currently known JWS algorithms: [Signature.entries] and [MAC.entries]. */
        override val entries: Set<JwsAlgorithm>
            get() = Signature.entries + MAC.entries
    }
}

object JwsAlgorithmSerializer : KSerializer<JwsAlgorithm> {

    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("JwsAlgorithmSerializer", PrimitiveKind.STRING)

    override fun serialize(encoder: Encoder, value: JwsAlgorithm) =
        JwaSerializer.serialize(encoder, value)

    override fun deserialize(decoder: Decoder): JwsAlgorithm {
        val decoded = decoder.decodeString()
        return JwsAlgorithm.entries.first { it.identifier == decoded }
    }
}

/**
 * Tries to find a matching JWS algorithm. Note that JWS imposes curve restrictions on ECDSA based on the digest.
 * Whatever has no built-in JWS algorithm is looked up through the registered [JwsAlgorithmProvider]s.
 *
 * @throws IllegalArgumentException for ECDSA and RSA-PSS parameters which neither JWS nor a provider covers
 * @throws UnsupportedCryptoException if there is no matching JWS algorithm otherwise
 */
@Throws(Throwable::class)
fun SignatureAlgorithm.toJwsAlgorithm(): JwsAlgorithm =
    when (this) {
        is EcdsaAlgorithm -> {
            val builtIn = when (digest) {
                Digest.SHA256 -> JwsAlgorithm.Signature.ES256
                Digest.SHA384 -> JwsAlgorithm.Signature.ES384
                Digest.SHA512 -> JwsAlgorithm.Signature.ES512
                else -> null
            }
            val curve = requiredCurve
            // if the curve is set, it must match the spec's curve
            builtIn?.takeIf { curve == null || curve === it.ecCurve }
                ?: providedJwsAlgorithm()
                ?: throw when {
                    builtIn == null -> IllegalArgumentException("ECDSA with $digest is unsupported by JWS")
                    curve?.isBuiltIn == false ->
                        UnsupportedCryptoException("ECDSA with $digest and $curve is unsupported by JWS")

                    else -> IllegalArgumentException(
                        "ECDSA with $digest and $curve does not map to JWS (${builtIn.ecCurve} is required)"
                    )
                }
        }

        is RsaAlgorithm -> when (val params = this.parameters) {
            is RsaAlgorithm.Parameters.Pkcs1Padded -> when (params.digest) {
                Digest.SHA1 -> JwsAlgorithm.Signature.NON_JWS_SHA1_WITH_RSA
                Digest.SHA256 -> JwsAlgorithm.Signature.RS256
                Digest.SHA384 -> JwsAlgorithm.Signature.RS384
                Digest.SHA512 -> JwsAlgorithm.Signature.RS512
                else -> providedJwsAlgorithm()
                    ?: throw UnsupportedCryptoException("RSA with PKCS#1 v1.5 padding and ${params.digest} is unsupported by JWS")
            }

            is RsaAlgorithm.Parameters.PssPadded -> when (params) {
                RsaAlgorithm.Parameters.PssPadded.DEFAULT_SHA256 -> JwsAlgorithm.Signature.PS256
                RsaAlgorithm.Parameters.PssPadded.DEFAULT_SHA384 -> JwsAlgorithm.Signature.PS384
                RsaAlgorithm.Parameters.PssPadded.DEFAULT_SHA512 -> JwsAlgorithm.Signature.PS512
                else -> providedJwsAlgorithm()
                    ?: throw IllegalArgumentException("RSA-PSS with ${params} is unsupported by JWS")
            }
        }

        else -> providedJwsAlgorithm() ?: throw UnsupportedCryptoException("$this has no JWS equivalent")
    }

private val builtInIdentifiers: Set<String> by lazy {
    (JwsAlgorithm.Signature.EC.entries + JwsAlgorithm.Signature.RSA.entries + JwsAlgorithm.MAC.entries +
            JweAlgorithm.entries).mapTo(HashSet()) { it.identifier }
}

/** Whether this is a contributed algorithm claiming a built-in identifier, which Signum ignores. */
private fun JwsAlgorithm.Signature.usesBuiltInIdentifier() =
    this is JwsAlgorithm.Signature.Custom && identifier in builtInIdentifiers

/** The first answer of the registered [JwsAlgorithmProvider]s. As in [providerEntries], a failing provider is skipped. */
private fun SignatureAlgorithm.providedJwsAlgorithm(): JwsAlgorithm.Signature? =
    ServiceLoader.load<JwsAlgorithmProvider>().firstNotNullOfOrNull { provider ->
        catchingUnwrapped { provider.toJwsAlgorithm(this) }.getOrNull()?.takeUnless { it.usesBuiltInIdentifier() }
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

/** Tries to find a matching JWS algorithm.*/
@Throws(Throwable::class)
fun SpecializedSignatureAlgorithm.toJwsAlgorithm() =
    this.algorithm.toJwsAlgorithm()
