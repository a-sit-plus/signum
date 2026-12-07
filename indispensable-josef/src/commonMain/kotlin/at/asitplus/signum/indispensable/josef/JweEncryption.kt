package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.misc.BitLength
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.Enumeration
import at.asitplus.signum.indispensable.symmetric.*
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * Supported JWE algorithms.
 *
 * See [RFC 7516](https://datatracker.ietf.org/doc/html/rfc7516)
 * and also [RFC 7518](https://datatracker.ietf.org/doc/html/rfc7518)
 */
@Serializable(with = JweEncryptionSerializer::class)
class JweEncryption private constructor(
    /** The name of this value's constant (formerly the enum constant name). */
    val name: String,
    /** The `enc` value ([RFC 7516 Section 4.1.2](https://www.rfc-editor.org/rfc/rfc7516#section-4.1.2)). */
    val identifier: String,
    /** The content encryption algorithm. */
    val algorithm: SymmetricEncryptionAlgorithm<*, *>,
) {

    override fun toString() = name

    companion object : Enumeration<JweEncryption> {
        /** AES GCM using a 128-bit key ([RFC 7518 Section 5.3](https://www.rfc-editor.org/rfc/rfc7518#section-5.3)). */
        val A128GCM = JweEncryption("A128GCM", "A128GCM", SymmetricEncryptionAlgorithm.AES_128.GCM)
        /** AES GCM using a 192-bit key ([RFC 7518 Section 5.3](https://www.rfc-editor.org/rfc/rfc7518#section-5.3)). */
        val A192GCM = JweEncryption("A192GCM", "A192GCM", SymmetricEncryptionAlgorithm.AES_192.GCM)
        /** AES GCM using a 256-bit key ([RFC 7518 Section 5.3](https://www.rfc-editor.org/rfc/rfc7518#section-5.3)). */
        val A256GCM = JweEncryption("A256GCM", "A256GCM", SymmetricEncryptionAlgorithm.AES_256.GCM)
        /** AES-128-CBC with HMAC SHA-256 ([RFC 7518 Section 5.2](https://www.rfc-editor.org/rfc/rfc7518#section-5.2)). */
        val A128CBC_HS256 = JweEncryption(
            "A128CBC_HS256", "A128CBC-HS256", SymmetricEncryptionAlgorithm.AES_128.CBC.HMAC.SHA_256
        )
        /** AES-192-CBC with HMAC SHA-384 ([RFC 7518 Section 5.2](https://www.rfc-editor.org/rfc/rfc7518#section-5.2)). */
        val A192CBC_HS384 = JweEncryption(
            "A192CBC_HS384", "A192CBC-HS384", SymmetricEncryptionAlgorithm.AES_192.CBC.HMAC.SHA_384
        )
        /** AES-256-CBC with HMAC SHA-512 ([RFC 7518 Section 5.2](https://www.rfc-editor.org/rfc/rfc7518#section-5.2)). */
        val A256CBC_HS512 = JweEncryption(
            "A256CBC_HS512", "A256CBC-HS512", SymmetricEncryptionAlgorithm.AES_256.CBC.HMAC.SHA_512
        )

        /** The built-in content encryption algorithms ([RFC 7518 Section 5.1](https://www.rfc-editor.org/rfc/rfc7518#section-5.1)). A static set. */
        override val entries: Set<JweEncryption> by lazy {
            linkedSetOf(A128GCM, A192GCM, A256GCM, A128CBC_HS256, A192CBC_HS384, A256CBC_HS512)
        }

        /** The values in [entries], formerly the enum's values. */
        @Deprecated("JweEncryption is no longer an enum", ReplaceWith("entries.toTypedArray()"))
        fun values(): Array<JweEncryption> = entries.toTypedArray()

        /** The value whose [name] is [name], formerly the enum's `valueOf`. */
        @Deprecated("JweEncryption is no longer an enum", ReplaceWith("entries.firstOrNull { it.name == name } ?: throw IllegalArgumentException(\"No JweEncryption named \" + name)"))
        @Throws(IllegalArgumentException::class)
        fun valueOf(name: String): JweEncryption =
            entries.firstOrNull { it.name == name } ?: throw IllegalArgumentException("No JweEncryption named $name")
    }

    @Deprecated("Clumsy name", ReplaceWith("identifier"))
    val text get() = identifier

    /**
     * For integrated AEAD algorithms, this is the length of the sole key.
     * For bolted-on AEAD algorithms with a dedicated MAC key, such as AES-CBC+HMAC,
     * this is the **length of the encryption key without the dedicated MAC key**.
     */
    val encryptionKeyLength: BitLength get() = algorithm.keySize

    val ivLength: BitLength
        get() = when (algorithm.requiresNonce()) {
            true -> algorithm.nonceSize
            false -> 0.bit
        }

    /**
     * for integrated AEAD algorithms, this is zero.
     * For bolted-on AEAD algorithms with a dedicated MAC, this behaves as the name implies
     */
    val dedicatedMacKeyLength: BitLength get() = if (algorithm.hasDedicatedMac()) algorithm.preferredMacKeyLength else 0.bit

    /**
     * For integrated AEAD algorithms, this is the length of the sole key.
     * For bolted-on AEAD algorithms with a dedicated MAC key, such as AES-CBC+HMAC,
     * this is the **length of the encryption key plus the length dedicated MAC key**.
     */
    val combinedEncryptionKeyLength: BitLength get() = encryptionKeyLength + dedicatedMacKeyLength

    /**
     * Auth tag length. Should we support unauthenticated encryption algorithms, this would be zero.
     */
    val authTagLength: BitLength get() = if (algorithm.isAuthenticated()) algorithm.authTagSize else 0.bit

    /**
     * Parses JWE key bytes for this algorithm and converts them to a [SymmetricKey].
     */
    @Throws(Throwable::class)
    fun symmetricKeyFromJsonWebKeyBytes(bytes: ByteArray) =
        if (algorithm.hasDedicatedMac()) algorithm.keyFrom(
            bytes.drop(bytes.size / 2).toByteArray(),
            bytes.take(bytes.size / 2).toByteArray()
        )
        else algorithm.keyFrom(bytes)

}

/**
 * Serializes a [JweEncryption] as its `enc` identifier. An unknown `enc` decodes to `null`, like an absent one, so it
 * is lost and not written back (a known limitation, see "Unknown Values" in the manual).
 */
object JweEncryptionSerializer : KSerializer<JweEncryption?> {

    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("JweEncryptionSerializer", PrimitiveKind.STRING)

    override fun serialize(encoder: Encoder, value: JweEncryption?) {
        value?.let { encoder.encodeString(it.identifier) }
    }

    override fun deserialize(decoder: Decoder): JweEncryption? {
        val decoded = decoder.decodeString()
        return JweEncryption.entries.firstOrNull { it.identifier == decoded }
    }
}
