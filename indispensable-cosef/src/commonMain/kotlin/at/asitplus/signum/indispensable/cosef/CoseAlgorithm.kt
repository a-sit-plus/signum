@file:Suppress("SERIALIZER_TYPE_INCOMPATIBLE")

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.nonFatalOrThrow
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.SignumEncodingHelpers.encodeWith
import at.asitplus.signum.indispensable.cosef.io.decodeIntExact
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCode
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.mac.SpecializedMessageAuthenticationCode
import at.asitplus.signum.indispensable.sign.SpecializedSignatureAlgorithm
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.symmetric.SpecializedSymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * See [COSE Algorithm Registry](https://www.iana.org/assignments/cose/cose.xhtml)
 */
@Serializable(with = CoseAlgorithmSerializer::class)
interface CoseAlgorithm {

    /**
     * Symmetric COSE algorithms: [MAC] and [SymmetricEncryption] algorithms. These families are not providerized:
     * their identifiers cannot be claimed by a [CoseSignatureAlgorithmProvider].
     */
    @Serializable(with = CoseAlgorithmSerializer::class)
    interface Symmetric : CoseAlgorithm {
        companion object
    }

    /**
     * The COSE algorithm identifier, an integer for every algorithm in the
     * [COSE Algorithms registry](https://www.iana.org/assignments/cose/cose.xhtml#algorithms), or a text string
     * (`int / tstr`, [RFC 9052 Section 3.1](https://www.rfc-editor.org/rfc/rfc9052.html#section-3.1)). Only an
     * [UNKNOWN] algorithm can have a [CoseIdentifier.Text] identifier.
     */
    val identifier: CoseIdentifier

    /**
     * The integer COSE algorithm identifier. The known algorithm families ([DataIntegrity], [SymmetricEncryption],
     * [Hash], [HPKE], [HPKE_KE]) always have one; use [identifier] for an algorithm of unknown family, whose identifier
     * may be a text string.
     *
     * @throws UnsupportedCryptoException if the [identifier] is a text string
     */
    @Deprecated(
        "An algorithm identifier can be a text string (RFC 9052 Section 3.1); use identifier, or coseValue on a " +
                "known algorithm family",
        ReplaceWith(
            "(identifier as CoseIdentifier.Numeric).value",
            "at.asitplus.signum.indispensable.cosef.CoseIdentifier"
        )
    )
    val coseValue: Int
        get() = when (val id = identifier) {
            is CoseIdentifier.Numeric -> id.value
            is CoseIdentifier.Text -> throw UnsupportedCryptoException("COSE algorithm $id has no integer identifier")
        }

    @Deprecated(
        "Use identifier instead",
        ReplaceWith(
            "(identifier as CoseIdentifier.Numeric).value",
            "at.asitplus.signum.indispensable.cosef.CoseIdentifier"
        )
    )
    @Suppress("DEPRECATION")
    val value get() = coseValue

    /**
     * A COSE algorithm that is not known: no registered [CoseSignatureAlgorithmProvider] and no built-in family claims
     * its [identifier].
     *
     * It only comes from decoding the `alg` of a [CoseKey] (label 3), which keeps an identifier it does not know, as
     * RFC 9052 Section 7.1 allows any `int / tstr`. The `alg` header parameter of a COSE message stays strict: an
     * unknown algorithm there fails decoding. A key decoded before the provider of its algorithm is registered keeps
     * its [UNKNOWN] algorithm; decode it again to resolve it.
     *
     * Equal to another [UNKNOWN] with the same [identifier], and to nothing else.
     */
    @Serializable(with = CoseAlgorithmSerializer::class)
    class UNKNOWN(override val identifier: CoseIdentifier) : CoseAlgorithm {
        override fun equals(other: Any?) = (other is UNKNOWN) && (identifier == other.identifier)
        override fun hashCode() = identifier.hashCode()
        override fun toString() = "Unknown COSE algorithm (identifier=$identifier)"
    }

    /** COSE algorithms that provide data integrity: the union of [CoseAlgorithm.Signature] and [CoseAlgorithm.MAC] algorithms. */
    @Serializable(with = CoseAlgorithmSerializer::class)
    abstract class DataIntegrity internal constructor(
        /** The integer COSE algorithm identifier, the value of [identifier]. */
        @Suppress("OVERRIDE_DEPRECATION")
        override val coseValue: Int
    ) : CoseAlgorithm {
        override val identifier: CoseIdentifier get() = CoseIdentifier.Numeric(coseValue)

        companion object

    }

    /** COSE content encryption algorithms (AEAD). Not providerized. */
    @Serializable(with = CoseAlgorithmSerializer::class)
    abstract class SymmetricEncryption internal constructor(
        /** The integer COSE algorithm identifier, the value of [identifier]. */
        @Suppress("OVERRIDE_DEPRECATION")
        override val coseValue: Int,
        override val algorithm: SymmetricEncryptionAlgorithm<*, *>
    ) :
        CoseAlgorithm.Symmetric, SpecializedSymmetricEncryptionAlgorithm {

        override val identifier: CoseIdentifier get() = CoseIdentifier.Numeric(coseValue)

        @Serializable(with = CoseAlgorithmSerializer::class)
        data object A128GCM : SymmetricEncryption(1, SymmetricEncryptionAlgorithm.AES_128.GCM)

        @Serializable(with = CoseAlgorithmSerializer::class)
        data object A192GCM : SymmetricEncryption(2, SymmetricEncryptionAlgorithm.AES_192.GCM)

        @Serializable(with = CoseAlgorithmSerializer::class)
        data object A256GCM : SymmetricEncryption(3, SymmetricEncryptionAlgorithm.AES_256.GCM)


        @Serializable(with = CoseAlgorithmSerializer::class)
        data object ChaCha20Poly1305 : SymmetricEncryption(24, SymmetricEncryptionAlgorithm.ChaCha20Poly1305)

        companion object
    }


    /**
     * A COSE signature algorithm: the COSE algorithm identifier [coseValue] (see the
     * [COSE Algorithms registry](https://www.iana.org/assignments/cose/cose.xhtml#algorithms)) bound to a
     * [SignatureAlgorithm].
     *
     * Open for [CoseSignatureAlgorithmProvider]s, which contribute further values through
     * [CoseSignatureAlgorithmProvider.decodeFromCose]. Values are compared by identity: construct each value once
     * and keep it in its provider. A value whose [coseValue] belongs to a non-providerized family ([MAC],
     * [SymmetricEncryption], [Hash], [HPKE], [HPKE_KE]) is unreachable by decoding.
     *
     * There is no list of all signature algorithms: registered providers can add any identifier.
     */
    @Serializable(with = CoseAlgorithmSerializer::class)
    open class Signature(coseValue: Int, override val algorithm: SignatureAlgorithm) :
        DataIntegrity(coseValue),
        SpecializedSignatureAlgorithm {

        override fun toString(): String = "CoseAlgorithm.Signature($coseValue, $algorithm)"

        // ECDSA with SHA-size
        @Serializable(with = CoseAlgorithmSerializer::class)
        data object ES256 : Signature(-7, EcdsaAlgorithm.withSHA256)

        @Serializable(with = CoseAlgorithmSerializer::class)
        data object ESP256 :
            Signature(-9, EcdsaAlgorithm(Digest.SHA256, requiredCurve = ECCurve.SECP_256_R_1))

        @Serializable(with = CoseAlgorithmSerializer::class)
        data object ES384 : Signature(-35, SignatureAlgorithm.ECDSAwithSHA384)

        @Serializable(with = CoseAlgorithmSerializer::class)
        data object ESP384 :
            Signature(-51, EcdsaAlgorithm(Digest.SHA384, requiredCurve = ECCurve.SECP_384_R_1))

        @Serializable(with = CoseAlgorithmSerializer::class)
        data object ES512 : Signature(-36, SignatureAlgorithm.ECDSAwithSHA512)

        @Serializable(with = CoseAlgorithmSerializer::class)
        data object ESP512 :
            Signature(-52, EcdsaAlgorithm(Digest.SHA512, requiredCurve = ECCurve.SECP_521_R_1))

        // RSASSA-PSS with SHA-size
        @Serializable(with = CoseAlgorithmSerializer::class)
        data object PS256 : Signature(-37, RsaAlgorithm.withSHA256andPSSPadding)

        @Serializable(with = CoseAlgorithmSerializer::class)
        data object PS384 : Signature(-38, SignatureAlgorithm.RSAwithSHA384andPSSPadding)

        @Serializable(with = CoseAlgorithmSerializer::class)
        data object PS512 : Signature(-39, SignatureAlgorithm.RSAwithSHA512andPSSPadding)

        // RSASSA-PKCS1-v1_5 with SHA-size
        @Serializable(with = CoseAlgorithmSerializer::class)
        data object RS256 : Signature(-257, SignatureAlgorithm.RSAwithSHA256andPKCS1Padding)

        @Serializable(with = CoseAlgorithmSerializer::class)
        data object RS384 : Signature(-258, SignatureAlgorithm.RSAwithSHA384andPKCS1Padding)

        @Serializable(with = CoseAlgorithmSerializer::class)
        data object RS512 : Signature(-259, SignatureAlgorithm.RSAwithSHA512andPKCS1Padding)

        // RSASSA-PKCS1-v1_5 using SHA-1
        @Serializable(with = CoseAlgorithmSerializer::class)
        data object RS1 : Signature(-65535, RsaAlgorithm(RsaAlgorithm.Parameters.Pkcs1Padded(Digest.SHA1)))

        companion object

    }


    /** COSE MAC algorithms. Not providerized. */
    @Serializable(with = CoseAlgorithmSerializer::class)
    abstract class MAC internal constructor(
        value: Int,
        override val algorithm: MessageAuthenticationCode
    ) :
        DataIntegrity(value), Symmetric, SpecializedMessageAuthenticationCode {

        val tagLength get() = algorithm.outputLength

        @Serializable(with = CoseAlgorithmSerializer::class)
        data object HS256_64 : MAC(4, HMAC.SHA256.truncatedTo(64.bit))

        @Serializable(with = CoseAlgorithmSerializer::class)
        data object HS256 : MAC(5, HMAC.SHA256)

        @Serializable(with = CoseAlgorithmSerializer::class)
        data object HS384 : MAC(6, HMAC.SHA384)

        @Serializable(with = CoseAlgorithmSerializer::class)
        data object HS512 : MAC(7, HMAC.SHA512)

        @Serializable(with = CoseAlgorithmSerializer::class)
        data object UNOFFICIAL_HS1 : MAC(-2341169 /*random inside private use range*/, HMAC.SHA1)

        companion object
    }

    /**
     * Hash algorithms, e.g. for the `x5t` header parameter (see [CoseCertificateHash]).
     *
     * See [RFC 9054, Section 2](https://www.rfc-editor.org/rfc/rfc9054.html#section-2).
     */
    @Serializable(with = CoseHashAlgorithmSerializer::class)
    abstract class Hash internal constructor(
        /** The integer COSE algorithm identifier, the value of [identifier]. */
        @Suppress("OVERRIDE_DEPRECATION")
        override val coseValue: Int,
        val digest: Digest
    ) : CoseAlgorithm {
        override val identifier: CoseIdentifier get() = CoseIdentifier.Numeric(coseValue)

        @Serializable(with = CoseHashAlgorithmSerializer::class)
        data object SHA1 : Hash(-14, Digest.SHA1)

        @Serializable(with = CoseHashAlgorithmSerializer::class)
        data object SHA256 : Hash(-16, Digest.SHA256)

        @Serializable(with = CoseHashAlgorithmSerializer::class)
        data object SHA384 : Hash(-43, Digest.SHA384)

        @Serializable(with = CoseHashAlgorithmSerializer::class)
        data object SHA512 : Hash(-44, Digest.SHA512)

        companion object
    }

    /** COSE HPKE Integrated Encryption algorithms. Not providerized. */
    @Serializable(with = CoseAlgorithmSerializer::class)
    abstract class HPKE internal constructor(
        /** The integer COSE algorithm identifier, the value of [identifier]. */
        @Suppress("OVERRIDE_DEPRECATION")
        override val coseValue: Int, val kem_id: Int, val kdf_id: Int, val aead_id: Int)
        : CoseAlgorithm
    {
        override val identifier: CoseIdentifier get() = CoseIdentifier.Numeric(coseValue)

        companion object
    }

    /** COSE HPKE Integrated Encryption using DHKEM(P-256, HKDF-SHA256) KEM, HKDF-SHA256 KDF, and AES-128-GCM AEAD */
    @Serializable(with = CoseAlgorithmSerializer::class)
    data object HPKE_0 : HPKE(35, 0x10, 0x1, 0x1)

    /** COSE HPKE Integrated Encryption using DHKEM(P-384, HKDF-SHA384) KEM, HKDF-SHA384 KDF, and AES-256-GCM AEAD */
    @Serializable(with = CoseAlgorithmSerializer::class)
    data object HPKE_1 : HPKE(37, 0x11, 0x2, 0x2)

    /** COSE HPKE Integrated Encryption using DHKEM(P-521, HKDF-SHA512) KEM, HKDF-SHA512 KDF, and AES-256-GCM AEAD */
    @Serializable(with = CoseAlgorithmSerializer::class)
    data object HPKE_2 : HPKE(39, 0x12, 0x3, 0x2)

    /** COSE HPKE Integrated Encryption using DHKEM(X25519, HKDF-SHA256) KEM, HKDF-SHA256 KDF, and AES-128-GCM AEAD */
    @Serializable(with = CoseAlgorithmSerializer::class)
    data object HPKE_3 : HPKE(41, 0x20, 0x1, 0x1)

    /** COSE HPKE Integrated Encryption using DHKEM(X25519, HKDF-SHA256) KEM, HKDF-SHA256 KDF, and ChaCha20Poly1305 AEAD */
    @Serializable(with = CoseAlgorithmSerializer::class)
    data object HPKE_4 : HPKE(42, 0x20, 0x1, 0x3)

    /** COSE HPKE Integrated Encryption using DHKEM(X448, HKDF-SHA512) KEM, HKDF-SHA512 KDF, and AES-256-GCM AEAD */
    @Serializable(with = CoseAlgorithmSerializer::class)
    data object HPKE_5 : HPKE(43, 0x21, 0x3, 0x2)

    /** COSE HPKE Integrated Encryption using DHKEM(X448, HKDF-SHA512) KEM, HKDF-SHA512 KDF, and ChaCha20Poly1305 AEAD */
    @Serializable(with = CoseAlgorithmSerializer::class)
    data object HPKE_6 : HPKE(44, 0x21, 0x3, 0x3)

    /** COSE HPKE Integrated Encryption using DHKEM(P-256, HKDF-SHA256) KEM, HKDF-SHA256 KDF, and AES-256-GCM AEAD */
    @Serializable(with = CoseAlgorithmSerializer::class)
    data object HPKE_7 : HPKE(45, 0x10, 0x1, 0x2)

    /** COSE HPKE Key Encryption algorithms. Not providerized. */
    @Serializable(with = CoseAlgorithmSerializer::class)
    abstract class HPKE_KE internal constructor(
        /** The integer COSE algorithm identifier, the value of [identifier]. */
        @Suppress("OVERRIDE_DEPRECATION")
        override val coseValue: Int, val kem_id: Int, val kdf_id: Int, val aead_id: Int)
        : CoseAlgorithm
    {
        override val identifier: CoseIdentifier get() = CoseIdentifier.Numeric(coseValue)

        companion object
    }

    /** COSE HPKE Key Encryption using DHKEM(P-256, HKDF-SHA256) KEM, HKDF-SHA256 KDF, and AES-128-GCM AEAD */
    @Serializable(with = CoseAlgorithmSerializer::class)
    data object HPKE_0_KE : HPKE_KE(46, 0x10, 0x1, 0x1)

    /** COSE HPKE Key Encryption using DHKEM(P-384, HKDF-SHA384) KEM, HKDF-SHA384 KDF, and AES-256-GCM AEAD */
    @Serializable(with = CoseAlgorithmSerializer::class)
    data object HPKE_1_KE : HPKE_KE(47, 0x11, 0x2, 0x2)

    /** COSE HPKE Key Encryption using DHKEM(P-521, HKDF-SHA512) KEM, HKDF-SHA512 KDF, and AES-256-GCM AEAD */
    @Serializable(with = CoseAlgorithmSerializer::class)
    data object HPKE_2_KE : HPKE_KE(48, 0x12, 0x3, 0x2)

    /** COSE HPKE Key Encryption using DHKEM(X25519, HKDF-SHA256) KEM, HKDF-SHA256 KDF, and AES-128-GCM AEAD */
    @Serializable(with = CoseAlgorithmSerializer::class)
    data object HPKE_3_KE : HPKE_KE(49, 0x20, 0x1, 0x1)

    /** COSE HPKE Key Encryption using DHKEM(X25519, HKDF-SHA256) KEM, HKDF-SHA256 KDF, and ChaCha20Poly1305 AEAD */
    @Serializable(with = CoseAlgorithmSerializer::class)
    data object HPKE_4_KE : HPKE_KE(50, 0x20, 0x1, 0x3)

    /** COSE HPKE Key Encryption using DHKEM(X448, HKDF-SHA512) KEM, HKDF-SHA512 KDF, and AES-256-GCM AEAD */
    @Serializable(with = CoseAlgorithmSerializer::class)
    data object HPKE_5_KE : HPKE_KE(51, 0x21, 0x3, 0x2)

    /** COSE HPKE Key Encryption using DHKEM(X448, HKDF-SHA512) KEM, HKDF-SHA512 KDF, and ChaCha20Poly1305 AEAD */
    @Serializable(with = CoseAlgorithmSerializer::class)
    data object HPKE_6_KE : HPKE_KE(52, 0x21, 0x3, 0x3)

    /** COSE HPKE Key Encryption using DHKEM(P-256, HKDF-SHA256) KEM, HKDF-SHA256 KDF, and AES-256-GCM AEAD */
    @Serializable(with = CoseAlgorithmSerializer::class)
    data object HPKE_7_KE : HPKE_KE(53, 0x10, 0x1, 0x2)

    companion object

}

/**
 * The algorithm of a non-providerized family ([CoseAlgorithm.MAC], [CoseAlgorithm.SymmetricEncryption],
 * [CoseAlgorithm.Hash], [CoseAlgorithm.HPKE], [CoseAlgorithm.HPKE_KE]) with the identifier [value], or `null`. These
 * are decoded before any signature provider is asked, so signature providers cannot shadow them.
 */
internal fun decodeFixedCoseAlgorithm(value: Int): CoseAlgorithm? = when (value) {
    CoseAlgorithm.MAC.HS256_64.coseValue -> CoseAlgorithm.MAC.HS256_64
    CoseAlgorithm.MAC.HS256.coseValue -> CoseAlgorithm.MAC.HS256
    CoseAlgorithm.MAC.HS384.coseValue -> CoseAlgorithm.MAC.HS384
    CoseAlgorithm.MAC.HS512.coseValue -> CoseAlgorithm.MAC.HS512
    CoseAlgorithm.MAC.UNOFFICIAL_HS1.coseValue -> CoseAlgorithm.MAC.UNOFFICIAL_HS1
    CoseAlgorithm.SymmetricEncryption.A128GCM.coseValue -> CoseAlgorithm.SymmetricEncryption.A128GCM
    CoseAlgorithm.SymmetricEncryption.A192GCM.coseValue -> CoseAlgorithm.SymmetricEncryption.A192GCM
    CoseAlgorithm.SymmetricEncryption.A256GCM.coseValue -> CoseAlgorithm.SymmetricEncryption.A256GCM
    CoseAlgorithm.SymmetricEncryption.ChaCha20Poly1305.coseValue -> CoseAlgorithm.SymmetricEncryption.ChaCha20Poly1305
    CoseAlgorithm.HPKE_0.coseValue -> CoseAlgorithm.HPKE_0
    CoseAlgorithm.HPKE_1.coseValue -> CoseAlgorithm.HPKE_1
    CoseAlgorithm.HPKE_2.coseValue -> CoseAlgorithm.HPKE_2
    CoseAlgorithm.HPKE_3.coseValue -> CoseAlgorithm.HPKE_3
    CoseAlgorithm.HPKE_4.coseValue -> CoseAlgorithm.HPKE_4
    CoseAlgorithm.HPKE_5.coseValue -> CoseAlgorithm.HPKE_5
    CoseAlgorithm.HPKE_6.coseValue -> CoseAlgorithm.HPKE_6
    CoseAlgorithm.HPKE_7.coseValue -> CoseAlgorithm.HPKE_7
    CoseAlgorithm.HPKE_0_KE.coseValue -> CoseAlgorithm.HPKE_0_KE
    CoseAlgorithm.HPKE_1_KE.coseValue -> CoseAlgorithm.HPKE_1_KE
    CoseAlgorithm.HPKE_2_KE.coseValue -> CoseAlgorithm.HPKE_2_KE
    CoseAlgorithm.HPKE_3_KE.coseValue -> CoseAlgorithm.HPKE_3_KE
    CoseAlgorithm.HPKE_4_KE.coseValue -> CoseAlgorithm.HPKE_4_KE
    CoseAlgorithm.HPKE_5_KE.coseValue -> CoseAlgorithm.HPKE_5_KE
    CoseAlgorithm.HPKE_6_KE.coseValue -> CoseAlgorithm.HPKE_6_KE
    CoseAlgorithm.HPKE_7_KE.coseValue -> CoseAlgorithm.HPKE_7_KE
    else -> decodeCoseHashAlgorithmOrNull(value)
}

/** The COSE hash algorithm with the identifier [value], or `null`. */
internal fun decodeCoseHashAlgorithmOrNull(value: Int): CoseAlgorithm.Hash? = when (value) {
    CoseAlgorithm.Hash.SHA1.coseValue -> CoseAlgorithm.Hash.SHA1
    CoseAlgorithm.Hash.SHA256.coseValue -> CoseAlgorithm.Hash.SHA256
    CoseAlgorithm.Hash.SHA384.coseValue -> CoseAlgorithm.Hash.SHA384
    CoseAlgorithm.Hash.SHA512.coseValue -> CoseAlgorithm.Hash.SHA512
    else -> null
}

/**
 * Decodes the COSE signature algorithm identifier [value] through the registered [CoseSignatureAlgorithmProvider]s,
 * newest first ([CoseSignatureAlgorithmProvider.decodeFromCose]).
 *
 * @throws UnsupportedCryptoException if [value] belongs to a non-providerized family, or no provider decodes it
 */
@Throws(UnsupportedCryptoException::class)
internal fun decodeCoseSignatureAlgorithm(value: Int): CoseAlgorithm.Signature {
    if (decodeFixedCoseAlgorithm(value) != null)
        throw UnsupportedCryptoException("COSE algorithm $value belongs to a family that is not provider-based")
    return coseSignatureProviders().get(value) { id ->
        decodeFromCose(id)?.also {
            require(it.coseValue == id) { "decodeFromCose($id) returned a value with identifier ${it.coseValue}" }
        }
    }
}

/** [decodeCoseSignatureAlgorithm], or `null` if no provider decodes [value]. */
internal fun decodeCoseSignatureAlgorithmOrNull(value: Int): CoseAlgorithm.Signature? =
    try { decodeCoseSignatureAlgorithm(value) } catch (_: UnsupportedCryptoException) { null }

/** Decodes a COSE `alg`: the non-providerized families first, then the signature providers. `null` if unknown. */
internal fun decodeCoseAlgorithmOrNull(value: Int): CoseAlgorithm? =
    decodeFixedCoseAlgorithm(value) ?: decodeCoseSignatureAlgorithmOrNull(value)

/**
 * Whether some registered [CoseSignatureAlgorithmProvider] decodes the identifier of [value] to [value] itself: a
 * genuine value, even if a newer provider shadows its identifier.
 */
internal fun isRegisteredCoseSignatureAlgorithm(value: CoseAlgorithm.Signature): Boolean =
    (decodeFixedCoseAlgorithm(value.coseValue) == null) && coseSignatureProviders().any { provider ->
        try {
            provider.decodeFromCose(value.coseValue) === value
        } catch (failure: Throwable) {
            val _ = failure.nonFatalOrThrow()
            false
        }
    }

/**
 * Serializes a [CoseAlgorithm] as its [identifier][CoseAlgorithm.identifier], an integer or (for an
 * [UNKNOWN][CoseAlgorithm.UNKNOWN] algorithm) a text string. Decoding is strict, as the `alg` header parameter needs:
 * it yields the algorithm of a non-providerized family with the decoded integer identifier or, for any other
 * identifier, the value of the newest [CoseSignatureAlgorithmProvider] that decodes it
 * ([CoseSignatureAlgorithmProvider.decodeFromCose]). It throws [SerializationException] for unknown identifiers and
 * text strings. A [CoseKey] decodes its own `alg` and keeps unknown identifiers.
 */
object CoseAlgorithmSerializer : KSerializer<CoseAlgorithm> {

    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("CoseAlgorithmSerializer", PrimitiveKind.INT)

    override fun serialize(encoder: Encoder, value: CoseAlgorithm) =
        CoseIdentifierSerializer.serialize(encoder, value.identifier)

    override fun deserialize(decoder: Decoder): CoseAlgorithm {
        val decoded = decoder.decodeIntExact()
        return decodeCoseAlgorithmOrNull(decoded)
            ?: throw SerializationException("Unsupported COSE algorithm $decoded")
    }

}

/**
 * Serializes [CoseAlgorithm.Hash], rejecting values of other [CoseAlgorithm]s on deserialization,
 * which [CoseAlgorithmSerializer] would accept (and Kotlin/JS would not catch by a cast).
 */
object CoseHashAlgorithmSerializer : KSerializer<CoseAlgorithm.Hash> {

    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("CoseHashAlgorithmSerializer", PrimitiveKind.INT)

    override fun serialize(encoder: Encoder, value: CoseAlgorithm.Hash) {
        encoder.encodeInt(value.coseValue)
    }

    override fun deserialize(decoder: Decoder): CoseAlgorithm.Hash {
        val decoded = decoder.decodeIntExact()
        return decodeCoseHashAlgorithmOrNull(decoded)
            ?: throw SerializationException("Unsupported COSE hash algorithm $decoded")
    }

}

/**
 * The COSE signature algorithm that signers of this algorithm emit: its COSE representation.
 *
 * Resolved like decoding, newest provider first: the registered [CoseSignatureAlgorithmProvider]s are asked through
 * [CoseSignatureAlgorithmProvider.encodeToCose], and the first one claiming this algorithm determines the identifier.
 * A `null` result or a non-fatal failure lets the next provider try. The built-in provider claims the built-in value
 * whose `algorithm` equals this one, so a curveless ECDSA algorithm maps to `ES256`/`ES384`/`ES512` and a curve-bound
 * one on its NIST curve to `ESP256`/`ESP384`/`ESP512`
 * ([RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html#name-elliptic-curve-digital-sign)).
 *
 * The value returned is what decoding the claimed identifier yields (the newest provider's
 * [CoseSignatureAlgorithmProvider.decodeFromCose]), since only the identifier goes on the wire. A provider registered
 * later can therefore shadow a built-in identifier such as `-7` for decoding and encoding alike.
 *
 * @throws UnsupportedCryptoException if no provider claims this algorithm, if the claimed identifier is not a known
 * COSE signature algorithm, or if the value decoding it yields is not
 * [cryptographically equal][SignatureAlgorithm.equalsCryptographically] to this algorithm or (for ECDSA with a
 * required curve) does not admit that curve. This includes non-default RSA-PSS parameters.
 */
@Throws(Throwable::class)
fun SignatureAlgorithm.toCoseAlgorithm(): CoseAlgorithm.Signature {
    Signum.installCosef()
    val identifier = encodeWith<CoseSignatureAlgorithmProvider, CoseAlgorithm.Signature, SignatureAlgorithm> {
        encodeToCose(it)
    }.coseValue
    val value = decodeCoseSignatureAlgorithmOrNull(identifier)
        ?: throw UnsupportedCryptoException("COSE algorithm $identifier, claimed for $this, is not a known COSE signature algorithm")
    if (!value.algorithm.equalsCryptographically(this))
        throw UnsupportedCryptoException("COSE algorithm $identifier decodes to ${value.algorithm}, which differs from $this")
    if (this is EcdsaAlgorithm) {
        val required = requiredCurve
        if ((required != null) && ((value.algorithm as? EcdsaAlgorithm)?.matchesRequiredCurve(required) != true))
            throw UnsupportedCryptoException("COSE algorithm $identifier decodes to ${value.algorithm}, which does not admit $required")
    }
    return value
}

/**
 * The COSE MAC algorithm of this HMAC (RFC 9053 Section 3.1).
 *
 * @throws UnsupportedCryptoException if its digest has no COSE identifier
 */
@Throws(Throwable::class)
fun HMAC.toCoseAlgorithm(): CoseAlgorithm.MAC =
    when (this) {
        HMAC.SHA1 -> CoseAlgorithm.MAC.UNOFFICIAL_HS1
        HMAC.SHA256 -> CoseAlgorithm.MAC.HS256
        HMAC.SHA384 -> CoseAlgorithm.MAC.HS384
        HMAC.SHA512 -> CoseAlgorithm.MAC.HS512
        else -> throw UnsupportedCryptoException("$this has no COSE equivalent")
    }

/**
 * The COSE MAC algorithm of this truncated MAC: `HMAC 256/64` for HMAC with SHA-256 truncated to 64 bits
 * (RFC 9053 Section 3.1).
 *
 * @throws UnsupportedCryptoException for any other truncation
 */
@Throws(Throwable::class)
fun MessageAuthenticationCode.Truncated.toCoseAlgorithm(): CoseAlgorithm.MAC =
    if ((inner == HMAC.SHA256) && (outputLength == 64.bit)) CoseAlgorithm.MAC.HS256_64
    else throw UnsupportedCryptoException("$this has no COSE equivalent")

/** The COSE MAC algorithm of a built-in HMAC or truncated HMAC; throws [UnsupportedCryptoException] otherwise. */
internal fun MessageAuthenticationCode.builtInCoseMacAlgorithm(): CoseAlgorithm.MAC = when (this) {
    is HMAC -> toCoseAlgorithm()
    is MessageAuthenticationCode.Truncated -> toCoseAlgorithm()
    else -> throw UnsupportedCryptoException("$this has no COSE equivalent")
}

/** The COSE content encryption algorithm `A128GCM`, `A192GCM` or `A256GCM` of this AES-GCM (RFC 9053 Section 4.1). */
fun SymmetricEncryptionAlgorithm.AES.GCM.toCoseAlgorithm(): CoseAlgorithm.SymmetricEncryption =
    when (keySize.bits) {
        128u -> CoseAlgorithm.SymmetricEncryption.A128GCM
        192u -> CoseAlgorithm.SymmetricEncryption.A192GCM
        256u -> CoseAlgorithm.SymmetricEncryption.A256GCM
        else -> throw UnsupportedCryptoException("$this has no COSE algorithm mapping")
    }

/** The COSE content encryption algorithm `ChaCha20/Poly1305` (RFC 9053 Section 4.3). */
fun SymmetricEncryptionAlgorithm.ChaCha20Poly1305.toCoseAlgorithm(): CoseAlgorithm.SymmetricEncryption =
    CoseAlgorithm.SymmetricEncryption.ChaCha20Poly1305

/**
 * The COSE content encryption algorithm of a built-in AES-GCM or ChaCha20-Poly1305 algorithm; throws
 * [UnsupportedCryptoException] otherwise.
 */
internal fun SymmetricEncryptionAlgorithm<*, *>.builtInCoseAlgorithm(): CoseAlgorithm.SymmetricEncryption = when (this) {
    is SymmetricEncryptionAlgorithm.AES.GCM -> toCoseAlgorithm()
    SymmetricEncryptionAlgorithm.ChaCha20Poly1305 -> SymmetricEncryptionAlgorithm.ChaCha20Poly1305.toCoseAlgorithm()
    else -> throw UnsupportedCryptoException("$this has no COSE algorithm mapping")
}

/** The COSE hash algorithm of this digest (RFC 9054 Section 2). */
fun WellKnownDigest.toCoseAlgorithm(): CoseAlgorithm.Hash =
    when (this) {
        is WellKnownDigest.SHA1 -> CoseAlgorithm.Hash.SHA1
        is WellKnownDigest.SHA256 -> CoseAlgorithm.Hash.SHA256
        is WellKnownDigest.SHA384 -> CoseAlgorithm.Hash.SHA384
        is WellKnownDigest.SHA512 -> CoseAlgorithm.Hash.SHA512
    }

/** Finds a matching COSE algorithm and retains the required curve for ESP variants. */
@Throws(Throwable::class)
fun SpecializedSignatureAlgorithm.toCoseAlgorithm(): CoseAlgorithm.Signature =
    this.algorithm.toCoseAlgorithm()

/**
 * The COSE MAC algorithm of [SpecializedMessageAuthenticationCode.algorithm]: see [HMAC.toCoseAlgorithm] and
 * [MessageAuthenticationCode.Truncated.toCoseAlgorithm].
 *
 * @throws UnsupportedCryptoException if it has no COSE identifier
 */
@Throws(Throwable::class)
fun SpecializedMessageAuthenticationCode.toCoseAlgorithm(): CoseAlgorithm.MAC =
    this.algorithm.builtInCoseMacAlgorithm()
