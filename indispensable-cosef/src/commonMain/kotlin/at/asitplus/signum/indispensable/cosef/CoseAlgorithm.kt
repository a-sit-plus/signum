@file:Suppress("SERIALIZER_TYPE_INCOMPATIBLE")
@file:OptIn(SignumInternals::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.Enumeration
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.providerEntries
import at.asitplus.signum.indispensable.*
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
 *
 * Third parties add signature algorithms through [Signature.Custom] and a [CoseAlgorithmProvider].
 */
@Serializable(with = CoseAlgorithmSerializer::class)
sealed interface CoseAlgorithm {

    @Serializable(with = CoseAlgorithmSerializer::class)
    sealed interface Symmetric : CoseAlgorithm {
        companion object : Enumeration<Symmetric> {
            // Cached because this set is static (closed) and never changes at runtime.
            // If this type is ever opened to providers, this must become a computed getter (e.g. via providerEntries),
            // since provider registration stays mutable after first access.
            override val entries: Set<Symmetric> by lazy {
                MAC.entries + SymmetricEncryption.entries
            }
        }
    }

    /**
     * See [COSE Algorithm Registry](https://www.iana.org/assignments/cose/cose.xhtml)
     */
    val coseValue: Int

    @Deprecated("Use value instead", ReplaceWith("coseValue"))
    val value get() = coseValue

    /** COSE algorithms that provide data integrity: the union of [CoseAlgorithm.Signature] and [CoseAlgorithm.MAC] algorithms. */
    @Serializable(with = CoseAlgorithmSerializer::class)
    sealed class DataIntegrity(override val coseValue: Int) : CoseAlgorithm {
        companion object : Enumeration<DataIntegrity> {
            /** Currently known data integrity algorithms: [Signature.entries] and [MAC.entries]. */
            override val entries: Set<DataIntegrity>
                get() = Signature.entries + MAC.entries
        }
    }

    @Serializable(with = CoseAlgorithmSerializer::class)
    sealed class SymmetricEncryption(
        override val coseValue: Int,
        override val algorithm: SymmetricEncryptionAlgorithm<*, *>
    ) :
        CoseAlgorithm.Symmetric, SpecializedSymmetricEncryptionAlgorithm {


        @Serializable(with = CoseAlgorithmSerializer::class)
        data object A128GCM : SymmetricEncryption(1, SymmetricEncryptionAlgorithm.AES_128.GCM)

        @Serializable(with = CoseAlgorithmSerializer::class)
        data object A192GCM : SymmetricEncryption(2, SymmetricEncryptionAlgorithm.AES_192.GCM)

        @Serializable(with = CoseAlgorithmSerializer::class)
        data object A256GCM : SymmetricEncryption(3, SymmetricEncryptionAlgorithm.AES_256.GCM)


        @Serializable(with = CoseAlgorithmSerializer::class)
        data object ChaCha20Poly1305 : SymmetricEncryption(24, SymmetricEncryptionAlgorithm.ChaCha20Poly1305)

        companion object : Enumeration<SymmetricEncryption> {
            // Cached: static (closed) set; see the note on the first lazy `entries` in this file.
            override val entries: Set<SymmetricEncryption> by lazy {
                setOf(
                    A128GCM,
                    A192GCM,
                    A256GCM,
                    ChaCha20Poly1305
                )
            }
        }
    }


    @Serializable(with = CoseAlgorithmSerializer::class)
    sealed class Signature(value: Int, override val algorithm: SignatureAlgorithm) :
        DataIntegrity(value),
        SpecializedSignatureAlgorithm {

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

        /**
         * A signature algorithm which is not built into Signum, identified in `alg` by [coseValue].
         *
         * Subclass or instantiate it, and contribute it through a [CoseAlgorithmProvider]: this makes it known to
         * [CoseAlgorithm.entries], to deserialization, to [toCoseAlgorithm] and to the parsing of `COSE_Sign1` signatures.
         * Instances are equal if their [coseValue]s are equal.
         *
         * [coseValue] should be registered in the IANA
         * ["COSE Algorithms" registry](https://www.iana.org/assignments/cose/cose.xhtml#algorithms), or be less than
         * -65536, which that registry reserves for private use. Contributions using the value of a built-in COSE algorithm
         * of any kind are ignored.
         */
        @Serializable(with = CoseAlgorithmSerializer::class)
        open class Custom(coseValue: Int, algorithm: SignatureAlgorithm) : Signature(coseValue, algorithm) {
            final override fun equals(other: Any?) = this === other || (other is Custom && coseValue == other.coseValue)
            final override fun hashCode() = coseValue
            override fun toString() = "Custom($coseValue)"
        }

        companion object : Enumeration<Signature> {
            /** Currently known signature algorithms: built-ins plus those contributed by registered [CoseAlgorithmProvider]s. */
            override val entries: Set<Signature>
                get() = builtIn +
                        providerEntries<CoseAlgorithmProvider, Signature> { coseAlgorithms }
                            .filterNot { it.usesBuiltInValue() }

            // Cached: static (closed) set.
            internal val builtIn: Set<Signature> by lazy {
                setOf(
                    ESP256,
                    ES256,
                    ESP384,
                    ES384,
                    ESP512,
                    ES512,
                    PS256,
                    PS384,
                    PS512,
                    RS256,
                    RS384,
                    RS512,
                    RS1,
                )
            }
        }

    }


    @Serializable(with = CoseAlgorithmSerializer::class)
    sealed class MAC(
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

        companion object : Enumeration<MAC> {
            // Cached: static (closed) set; see the note on the first lazy `entries` in this file.
            override val entries: Set<MAC> by lazy {
                setOf(
                    HS256,
                    HS256_64,
                    HS384,
                    HS512,
                    UNOFFICIAL_HS1,
                )
            }
        }
    }

    /**
     * Hash algorithms, e.g. for the `x5t` header parameter (see [CoseCertificateHash]).
     *
     * See [RFC 9054, Section 2](https://www.rfc-editor.org/rfc/rfc9054.html#section-2).
     */
    @Serializable(with = CoseHashAlgorithmSerializer::class)
    sealed class Hash(override val coseValue: Int, val digest: Digest) : CoseAlgorithm {

        @Serializable(with = CoseHashAlgorithmSerializer::class)
        data object SHA1 : Hash(-14, Digest.SHA1)

        @Serializable(with = CoseHashAlgorithmSerializer::class)
        data object SHA256 : Hash(-16, Digest.SHA256)

        @Serializable(with = CoseHashAlgorithmSerializer::class)
        data object SHA384 : Hash(-43, Digest.SHA384)

        @Serializable(with = CoseHashAlgorithmSerializer::class)
        data object SHA512 : Hash(-44, Digest.SHA512)

        companion object : Enumeration<Hash> {
            // Cached: static (closed) set; see the note on the first lazy `entries` in this file.
            override val entries: Set<Hash> by lazy {
                setOf(
                    SHA1,
                    SHA256,
                    SHA384,
                    SHA512,
                )
            }
        }
    }

    sealed class HPKE(
        override val coseValue: Int, val kem_id: Int, val kdf_id: Int, val aead_id: Int)
        : CoseAlgorithm
    {
        companion object : Enumeration<HPKE> {
            // Cached: static (closed) set; see the note on the first lazy `entries` in this file.
            override val entries: Set<HPKE> by lazy {
                setOf(HPKE_0, HPKE_1, HPKE_2, HPKE_3, HPKE_4, HPKE_5, HPKE_6, HPKE_7)
            }
        }
    }

    /** COSE HPKE Integrated Encryption using DHKEM(P-256, HKDF-SHA256) KEM, HKDF-SHA256 KDF, and AES-128-GCM AEAD */
    data object HPKE_0 : HPKE(35, 0x10, 0x1, 0x1)

    /** COSE HPKE Integrated Encryption using DHKEM(P-384, HKDF-SHA384) KEM, HKDF-SHA384 KDF, and AES-256-GCM AEAD */
    data object HPKE_1 : HPKE(37, 0x11, 0x2, 0x2)

    /** COSE HPKE Integrated Encryption using DHKEM(P-521, HKDF-SHA512) KEM, HKDF-SHA512 KDF, and AES-256-GCM AEAD */
    data object HPKE_2 : HPKE(39, 0x12, 0x3, 0x2)

    /** COSE HPKE Integrated Encryption using DHKEM(X25519, HKDF-SHA256) KEM, HKDF-SHA256 KDF, and AES-128-GCM AEAD */
    data object HPKE_3 : HPKE(41, 0x20, 0x1, 0x1)

    /** COSE HPKE Integrated Encryption using DHKEM(X25519, HKDF-SHA256) KEM, HKDF-SHA256 KDF, and ChaCha20Poly1305 AEAD */
    data object HPKE_4 : HPKE(42, 0x20, 0x1, 0x3)

    /** COSE HPKE Integrated Encryption using DHKEM(X448, HKDF-SHA512) KEM, HKDF-SHA512 KDF, and AES-256-GCM AEAD */
    data object HPKE_5 : HPKE(43, 0x21, 0x3, 0x2)

    /** COSE HPKE Integrated Encryption using DHKEM(X448, HKDF-SHA512) KEM, HKDF-SHA512 KDF, and ChaCha20Poly1305 AEAD */
    data object HPKE_6 : HPKE(44, 0x21, 0x3, 0x3)

    /** COSE HPKE Integrated Encryption using DHKEM(P-256, HKDF-SHA256) KEM, HKDF-SHA256 KDF, and AES-256-GCM AEAD */
    data object HPKE_7 : HPKE(45, 0x10, 0x1, 0x2)

    sealed class HPKE_KE(
        override val coseValue: Int, val kem_id: Int, val kdf_id: Int, val aead_id: Int)
        : CoseAlgorithm
    {
        companion object : Enumeration<HPKE_KE> {
            // Cached: static (closed) set; see the note on the first lazy `entries` in this file.
            override val entries: Set<HPKE_KE> by lazy {
                setOf(HPKE_0_KE, HPKE_1_KE, HPKE_2_KE, HPKE_3_KE, HPKE_4_KE, HPKE_5_KE, HPKE_6_KE, HPKE_7_KE)
            }
        }
    }

    /** COSE HPKE Key Encryption using DHKEM(P-256, HKDF-SHA256) KEM, HKDF-SHA256 KDF, and AES-128-GCM AEAD */
    data object HPKE_0_KE : HPKE_KE(46, 0x10, 0x1, 0x1)

    /** COSE HPKE Key Encryption using DHKEM(P-384, HKDF-SHA384) KEM, HKDF-SHA384 KDF, and AES-256-GCM AEAD */
    data object HPKE_1_KE : HPKE_KE(47, 0x11, 0x2, 0x2)

    /** COSE HPKE Key Encryption using DHKEM(P-521, HKDF-SHA512) KEM, HKDF-SHA512 KDF, and AES-256-GCM AEAD */
    data object HPKE_2_KE : HPKE_KE(48, 0x12, 0x3, 0x2)

    /** COSE HPKE Key Encryption using DHKEM(X25519, HKDF-SHA256) KEM, HKDF-SHA256 KDF, and AES-128-GCM AEAD */
    data object HPKE_3_KE : HPKE_KE(49, 0x20, 0x1, 0x1)

    /** COSE HPKE Key Encryption using DHKEM(X25519, HKDF-SHA256) KEM, HKDF-SHA256 KDF, and ChaCha20Poly1305 AEAD */
    data object HPKE_4_KE : HPKE_KE(50, 0x20, 0x1, 0x3)

    /** COSE HPKE Key Encryption using DHKEM(X448, HKDF-SHA512) KEM, HKDF-SHA512 KDF, and AES-256-GCM AEAD */
    data object HPKE_5_KE : HPKE_KE(51, 0x21, 0x3, 0x2)

    /** COSE HPKE Key Encryption using DHKEM(X448, HKDF-SHA512) KEM, HKDF-SHA512 KDF, and ChaCha20Poly1305 AEAD */
    data object HPKE_6_KE : HPKE_KE(52, 0x21, 0x3, 0x3)

    /** COSE HPKE Key Encryption using DHKEM(P-256, HKDF-SHA256) KEM, HKDF-SHA256 KDF, and AES-256-GCM AEAD */
    data object HPKE_7_KE : HPKE_KE(53, 0x10, 0x1, 0x2)

    companion object : Enumeration<CoseAlgorithm> {
        /** Currently known algorithms: built-ins plus signature algorithms contributed by registered [CoseAlgorithmProvider]s. */
        override val entries: Set<CoseAlgorithm>
            get() = DataIntegrity.entries + SymmetricEncryption.entries + Hash.entries + HPKE.entries + HPKE_KE.entries
    }

}

object CoseAlgorithmSerializer : KSerializer<CoseAlgorithm> {

    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("CoseAlgorithmSerializer", PrimitiveKind.INT)

    override fun serialize(encoder: Encoder, value: CoseAlgorithm) {
        value.let { encoder.encodeInt(it.coseValue) }
    }

    override fun deserialize(decoder: Decoder): CoseAlgorithm {
        val decoded = decoder.decodeIntExact()
        return CoseAlgorithm.entries.firstOrNull { it.coseValue == decoded }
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
        return CoseAlgorithm.Hash.entries.firstOrNull { it.coseValue == decoded }
            ?: throw SerializationException("Unsupported COSE hash algorithm $decoded")
    }

}

/**
 * Tries to find a matching COSE algorithm. Note that COSE imposes curve restrictions on ECDSA based on the digest.
 * Whatever has no built-in COSE algorithm is looked up through the registered [CoseAlgorithmProvider]s.
 *
 * @throws UnsupportedCryptoException if there is no matching COSE algorithm
 */
@Throws(Throwable::class)
fun SignatureAlgorithm.toCoseAlgorithm(): CoseAlgorithm.Signature =
    when (this) {
        is EcdsaAlgorithm -> when (this.digest) {
            Digest.SHA256 -> when {
                requiredCurve === ECCurve.SECP_256_R_1 -> CoseAlgorithm.Signature.ESP256
                requiredCurve == null -> CoseAlgorithm.Signature.ES256
                else -> providedCoseAlgorithm()
                    ?: throw UnsupportedCryptoException("ECDSA with ${this.digest} and $requiredCurve is unsupported by COSE")
            }

            Digest.SHA384 -> when {
                requiredCurve === ECCurve.SECP_384_R_1 -> CoseAlgorithm.Signature.ESP384
                requiredCurve == null -> CoseAlgorithm.Signature.ES384
                else -> providedCoseAlgorithm()
                    ?: throw UnsupportedCryptoException("ECDSA with ${this.digest} and $requiredCurve is unsupported by COSE")
            }

            Digest.SHA512 -> when {
                requiredCurve === ECCurve.SECP_521_R_1 -> CoseAlgorithm.Signature.ESP512
                requiredCurve == null -> CoseAlgorithm.Signature.ES512
                else -> providedCoseAlgorithm()
                    ?: throw UnsupportedCryptoException("ECDSA with ${this.digest} and $requiredCurve is unsupported by COSE")
            }

            else -> providedCoseAlgorithm()
                ?: throw UnsupportedCryptoException("ECDSA with ${this.digest} is unsupported by COSE")
        }

        is RsaAlgorithm -> when (this.parameters) {
            is RsaAlgorithm.Parameters.Pkcs1Padded -> when (this.digest) {
                Digest.SHA1 -> CoseAlgorithm.Signature.RS1
                Digest.SHA256 -> CoseAlgorithm.Signature.RS256
                Digest.SHA384 -> CoseAlgorithm.Signature.RS384
                Digest.SHA512 -> CoseAlgorithm.Signature.RS512
                else -> providedCoseAlgorithm()
                    ?: throw UnsupportedCryptoException("RSA with PKCS#1 v1.5 padding and ${this.digest} is unsupported by COSE")
            }

            is RsaAlgorithm.Parameters.PssPadded -> when (this.digest) {
                Digest.SHA256 -> CoseAlgorithm.Signature.PS256
                Digest.SHA384 -> CoseAlgorithm.Signature.PS384
                Digest.SHA512 -> CoseAlgorithm.Signature.PS512
                else -> providedCoseAlgorithm()
                    ?: throw UnsupportedCryptoException("RSA-PSS with ${this.digest} is unsupported by COSE")
            }
        }

        else -> providedCoseAlgorithm() ?: throw UnsupportedCryptoException("$this has no COSE equivalent")
    }

private val builtInValues: Set<Int> by lazy {
    (CoseAlgorithm.Signature.builtIn + CoseAlgorithm.MAC.entries + CoseAlgorithm.SymmetricEncryption.entries +
            CoseAlgorithm.Hash.entries + CoseAlgorithm.HPKE.entries + CoseAlgorithm.HPKE_KE.entries)
        .mapTo(HashSet()) { it.coseValue }
}

/** Whether this is a contributed algorithm claiming a built-in COSE value, which Signum ignores. */
private fun CoseAlgorithm.Signature.usesBuiltInValue() =
    this is CoseAlgorithm.Signature.Custom && coseValue in builtInValues

/** The first answer of the registered [CoseAlgorithmProvider]s. As in [providerEntries], a failing provider is skipped. */
private fun SignatureAlgorithm.providedCoseAlgorithm(): CoseAlgorithm.Signature? =
    ServiceLoader.load<CoseAlgorithmProvider>().firstNotNullOfOrNull { provider ->
        catchingUnwrapped { provider.toCoseAlgorithm(this) }.getOrNull()?.takeUnless { it.usesBuiltInValue() }
    }

/** Tries to find a matching COSE algorithm. Note that [CoseAlgorithm.MAC.HS256_64] cannot be mapped automatically. */
@Throws(Throwable::class)
fun MessageAuthenticationCode.toCoseAlgorithm(): CoseAlgorithm.MAC =
    when (this) {
        HMAC.SHA1 -> CoseAlgorithm.MAC.UNOFFICIAL_HS1
        HMAC.SHA256 -> CoseAlgorithm.MAC.HS256
        HMAC.SHA384 -> CoseAlgorithm.MAC.HS384
        HMAC.SHA512 -> CoseAlgorithm.MAC.HS512
        is MessageAuthenticationCode.Truncated -> when {
            (inner == HMAC.SHA256) && (outputLength == 64.bit) -> CoseAlgorithm.MAC.HS256_64
            else -> throw UnsupportedCryptoException("$this has no COSE equivalent")
        }
        else -> throw UnsupportedCryptoException("$this has no COSE equivalent")
    }

/** Tries to find a matching COSE algorithm. Note that only AES-GCM and ChaCha/Poly are supported. */
@Throws(Throwable::class)
fun SymmetricEncryptionAlgorithm<*, *>.toCoseAlgorithm(): CoseAlgorithm.SymmetricEncryption =
    when {
        this === SymmetricEncryptionAlgorithm.ChaCha20Poly1305 -> CoseAlgorithm.SymmetricEncryption.ChaCha20Poly1305
        this === SymmetricEncryptionAlgorithm.AES_128.GCM -> CoseAlgorithm.SymmetricEncryption.A128GCM
        this === SymmetricEncryptionAlgorithm.AES_192.GCM -> CoseAlgorithm.SymmetricEncryption.A192GCM
        this === SymmetricEncryptionAlgorithm.AES_256.GCM -> CoseAlgorithm.SymmetricEncryption.A256GCM
        else -> throw UnsupportedCryptoException("$this has no COSE algorithm mapping")
    }

/** Tries to find a matching COSE algorithm. Note that only SHA-1 and SHA-2 with 256, 384 and 512 bits are supported. */
@Throws(Throwable::class)
fun Digest.toCoseAlgorithm(): CoseAlgorithm.Hash =
    when (this) {
        Digest.SHA1 -> CoseAlgorithm.Hash.SHA1
        Digest.SHA256 -> CoseAlgorithm.Hash.SHA256
        Digest.SHA384 -> CoseAlgorithm.Hash.SHA384
        Digest.SHA512 -> CoseAlgorithm.Hash.SHA512
        else -> throw UnsupportedCryptoException("$this has no COSE algorithm mapping")
    }

/** Tries to find a matching COSE algorithm. Note that COSE imposes curve restrictions on ECDSA based on the digest. */
@Throws(Throwable::class)
fun SpecializedSignatureAlgorithm.toCoseAlgorithm(): CoseAlgorithm.Signature =
    this.algorithm.toCoseAlgorithm()

/** Tries to find a matching COSE algorithm. Note that COSE imposes curve restrictions on ECDSA based on the digest. */
@Throws(Throwable::class)
fun SpecializedMessageAuthenticationCode.toCoseAlgorithm(): CoseAlgorithm.MAC =
    this.algorithm.toCoseAlgorithm()
