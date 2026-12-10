package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.symmetric.SpecializedSymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/** JWE key management and content encryption algorithms, identified by [identifier]. */
@Suppress("SERIALIZER_TYPE_INCOMPATIBLE")
@Serializable(with = JweAlgorithmSerializer::class)
abstract class JweAlgorithm internal constructor(override val identifier: String) : JsonWebAlgorithm {

    /**
     * ECDH-ES as per [RFC 8037](https://datatracker.ietf.org/doc/html/rfc8037#section-3.2)
     */
    @Serializable(with = JweAlgorithmSerializer::class)
    object ECDH_ES : JweAlgorithm("ECDH-ES")

    abstract class HPKE internal constructor(
        identifier: String, val kem_id: Int, val kdf_id: Int, val aead_id: Int
    ) : JweAlgorithm(identifier) {
        companion object
    }

    abstract class HPKE_KE internal constructor(
        identifier: String, val kem_id: Int, val kdf_id: Int, val aead_id: Int
    ) : JweAlgorithm(identifier) {
        companion object
    }

    /** Integrated Encryption with HPKE using DHKEM(P-256, HKDF-SHA256) KEM, HKDF-SHA256 KDF and AES-128-GCM AEAD */
    data object HPKE_0 : HPKE("HPKE-0", 0x10, 0x1, 0x1)

    /** Integrated Encryption with HPKE using DHKEM(P-384, HKDF-SHA384) KEM, HKDF-SHA384 KDF, and AES-256-GCM AEAD */
    data object HPKE_1 : HPKE("HPKE-1", 0x11, 0x2, 0x2)

    /** Integrated Encryption with HPKE using DHKEM(P-521, HKDF-SHA512) KEM, HKDF-SHA512 KDF, and AES-256-GCM AEAD */
    data object HPKE_2 : HPKE("HPKE-2", 0x12, 0x3, 0x2)

    /** Integrated Encryption with HPKE using DHKEM(X25519, HKDF-SHA256) KEM, HKDF-SHA256 KDF, and AES-128-GCM AEAD */
    data object HPKE_3 : HPKE("HPKE-3", 0x20, 0x1, 0x1)

    /** Integrated Encryption with HPKE using DHKEM(X25519, HKDF-SHA256) KEM, HKDF-SHA256 KDF, and ChaCha20Poly1305 AEAD */
    data object HPKE_4 : HPKE("HPKE-4", 0x20, 0x1, 0x3)

    /** Integrated Encryption with HPKE using DHKEM(X448, HKDF-SHA512) KEM, HKDF-SHA512 KDF, and AES-256-GCM AEAD */
    data object HPKE_5 : HPKE("HPKE-5", 0x21, 0x3, 0x2)

    /** Integrated Encryption with HPKE using DHKEM(X448, HKDF-SHA512) KEM, HKDF-SHA512 KDF, and ChaCha20Poly1305 AEAD */
    data object HPKE_6 : HPKE("HPKE-6", 0x21, 0x3, 0x3)

    /** Integrated Encryption with HPKE using DHKEM(P-256, HKDF-SHA256) KEM, HKDF-SHA256 KDF, and AES-256-GCM AEAD */
    data object HPKE_7 : HPKE("HPKE-7", 0x10, 0x1, 0x2)

    /** Key Encryption with HPKE using DHKEM(P-256, HKDF-SHA256) KEM, HKDF-SHA256 KDF and AES-128-GCM AEAD */
    data object HPKE_0_KE : HPKE_KE("HPKE-0-KE", 0x10, 0x1, 0x1)

    /** Key Encryption with HPKE using DHKEM(P-384, HKDF-SHA384) KEM, HKDF-SHA384 KDF, and AES-256-GCM AEAD */
    data object HPKE_1_KE : HPKE_KE("HPKE-1-KE", 0x11, 0x2, 0x2)

    /** Key Encryption with HPKE using DHKEM(P-521, HKDF-SHA512) KEM, HKDF-SHA512 KDF, and AES-256-GCM AEAD */
    data object HPKE_2_KE : HPKE_KE("HPKE-2-KE", 0x12, 0x3, 0x2)

    /** Key Encryption with HPKE using DHKEM(X25519, HKDF-SHA256) KEM, HKDF-SHA256 KDF, and AES-128-GCM AEAD */
    data object HPKE_3_KE : HPKE_KE("HPKE-3-KE", 0x20, 0x1, 0x1)

    /** Key Encryption with HPKE using DHKEM(X25519, HKDF-SHA256) KEM, HKDF-SHA256 KDF, and ChaCha20Poly1305 AEAD */
    data object HPKE_4_KE : HPKE_KE("HPKE-4-KE", 0x20, 0x1, 0x3)

    /** Key Encryption with HPKE using DHKEM(X448, HKDF-SHA512) KEM, HKDF-SHA512 KDF, and AES-256-GCM AEAD */
    data object HPKE_5_KE : HPKE_KE("HPKE-5-KE", 0x21, 0x3, 0x2)

    /** Key Encryption with HPKE using DHKEM(X448, HKDF-SHA512) KEM, HKDF-SHA512 KDF, and ChaCha20Poly1305 AEAD */
    data object HPKE_6_KE : HPKE_KE("HPKE-6-KE", 0x21, 0x3, 0x3)

    /** Key Encryption with HPKE using DHKEM(P-256, HKDF-SHA256) KEM, HKDF-SHA256 KDF, and AES-256-GCM AEAD */
    data object HPKE_7_KE : HPKE_KE("HPKE-7-KE", 0x10, 0x1, 0x2)

    abstract class Symmetric internal constructor(
        identifier: String,
        override val algorithm: SymmetricEncryptionAlgorithm<*, *>
    ) : JweAlgorithm(identifier), SpecializedSymmetricEncryptionAlgorithm {

        companion object
    }

    @Serializable(with = JweAlgorithmSerializer::class)
    object A128KW : JweAlgorithm.Symmetric("A128KW", SymmetricEncryptionAlgorithm.AES_128.WRAP.RFC3394)

    @Serializable(with = JweAlgorithmSerializer::class)
    object A192KW : JweAlgorithm.Symmetric("A192KW", SymmetricEncryptionAlgorithm.AES_192.WRAP.RFC3394)

    @Serializable(with = JweAlgorithmSerializer::class)
    object A256KW : JweAlgorithm.Symmetric("A256KW", SymmetricEncryptionAlgorithm.AES_256.WRAP.RFC3394)

    @Serializable(with = JweAlgorithmSerializer::class)
    object A128GCMKW : JweAlgorithm.Symmetric("A128GCMKW", SymmetricEncryptionAlgorithm.AES_128.GCM)

    @Serializable(with = JweAlgorithmSerializer::class)
    object A192GCMKW : JweAlgorithm.Symmetric("A192GCMKW", SymmetricEncryptionAlgorithm.AES_192.GCM)

    @Serializable(with = JweAlgorithmSerializer::class)
    object A256GCMKW : JweAlgorithm.Symmetric("A256GCMKW", SymmetricEncryptionAlgorithm.AES_256.GCM)

    @Serializable(with = JweAlgorithmSerializer::class)
    object RSA_OAEP_256 : JweAlgorithm("RSA-OAEP-256")

    @Serializable(with = JweAlgorithmSerializer::class)
    object RSA_OAEP_384 : JweAlgorithm("RSA-OAEP-384")

    @Serializable(with = JweAlgorithmSerializer::class)
    object RSA_OAEP_512 : JweAlgorithm("RSA-OAEP-512")

    /** An identifier that is not a known [JweAlgorithm]. Equal to another [UNKNOWN] with the same identifier. */
    @Serializable(with = JweAlgorithmSerializer::class)
    class UNKNOWN(identifier: String) : JweAlgorithm(identifier) {
        override fun equals(other: Any?) = (other is UNKNOWN) && (identifier == other.identifier)
        override fun hashCode() = identifier.hashCode()
    }

    override fun toString() = "${this::class.simpleName}(identifier='$identifier')"

    companion object {
        /** The known algorithm with [identifier], or `null`. */
        internal fun decodeOrNull(identifier: String): JweAlgorithm? = when (identifier) {
            ECDH_ES.identifier -> ECDH_ES
            A128KW.identifier -> A128KW
            A192KW.identifier -> A192KW
            A256KW.identifier -> A256KW
            A128GCMKW.identifier -> A128GCMKW
            A192GCMKW.identifier -> A192GCMKW
            A256GCMKW.identifier -> A256GCMKW
            RSA_OAEP_256.identifier -> RSA_OAEP_256
            RSA_OAEP_384.identifier -> RSA_OAEP_384
            RSA_OAEP_512.identifier -> RSA_OAEP_512
            HPKE_0.identifier -> HPKE_0
            HPKE_1.identifier -> HPKE_1
            HPKE_2.identifier -> HPKE_2
            HPKE_3.identifier -> HPKE_3
            HPKE_4.identifier -> HPKE_4
            HPKE_5.identifier -> HPKE_5
            HPKE_6.identifier -> HPKE_6
            HPKE_7.identifier -> HPKE_7
            HPKE_0_KE.identifier -> HPKE_0_KE
            HPKE_1_KE.identifier -> HPKE_1_KE
            HPKE_2_KE.identifier -> HPKE_2_KE
            HPKE_3_KE.identifier -> HPKE_3_KE
            HPKE_4_KE.identifier -> HPKE_4_KE
            HPKE_5_KE.identifier -> HPKE_5_KE
            HPKE_6_KE.identifier -> HPKE_6_KE
            HPKE_7_KE.identifier -> HPKE_7_KE
            else -> null
        }
    }

}

/**
 * The JWE key wrapping algorithm `A128KW`, `A192KW` or `A256KW` of this AES key wrap
 * ([RFC 7518 Section 4.4](https://www.rfc-editor.org/rfc/rfc7518#section-4.4)).
 */
fun SymmetricEncryptionAlgorithm.AES.WRAP.RFC3394.toJweKwAlgorithm(): JweAlgorithm.Symmetric =
    when (keySize.bits) {
        128u -> JweAlgorithm.A128KW
        192u -> JweAlgorithm.A192KW
        256u -> JweAlgorithm.A256KW
        else -> throw UnsupportedCryptoException("$this has no JWE key wrapping algorithm")
    }

/**
 * The JWE key wrapping algorithm `A128GCMKW`, `A192GCMKW` or `A256GCMKW` of this AES-GCM
 * ([RFC 7518 Section 4.7](https://www.rfc-editor.org/rfc/rfc7518#section-4.7)).
 */
fun SymmetricEncryptionAlgorithm.AES.GCM.toJweKwAlgorithm(): JweAlgorithm.Symmetric =
    when (keySize.bits) {
        128u -> JweAlgorithm.A128GCMKW
        192u -> JweAlgorithm.A192GCMKW
        256u -> JweAlgorithm.A256GCMKW
        else -> throw UnsupportedCryptoException("$this has no JWE key wrapping algorithm")
    }

/**
 * The JWE key wrapping algorithm of a built-in AES key wrap or AES-GCM algorithm.
 *
 * @throws UnsupportedCryptoException for any other algorithm
 */
internal fun SymmetricEncryptionAlgorithm<*, *>.builtInJweKwAlgorithm(): JweAlgorithm.Symmetric = when (this) {
    is SymmetricEncryptionAlgorithm.AES.WRAP.RFC3394 -> toJweKwAlgorithm()
    is SymmetricEncryptionAlgorithm.AES.GCM -> toJweKwAlgorithm()
    else -> throw UnsupportedCryptoException("$this is not a supported key wrapping algorithm for JWE")
}

object JweAlgorithmSerializer : KSerializer<JweAlgorithm> {

    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("JweAlgorithmSerializer", PrimitiveKind.STRING)

    override fun serialize(encoder: Encoder, value: JweAlgorithm) =
        JwaSerializer.serialize(encoder, value)

    override fun deserialize(decoder: Decoder): JweAlgorithm {
        val decoded = decoder.decodeString()
        return JweAlgorithm.decodeOrNull(decoded) ?: JweAlgorithm.UNKNOWN(decoded)
    }

}
