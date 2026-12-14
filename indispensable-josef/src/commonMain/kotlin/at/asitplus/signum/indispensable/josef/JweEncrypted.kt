package at.asitplus.signum.indispensable.josef

import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.SerializationException
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import io.matthewnelson.encoding.core.Decoder.Companion.decodeToByteArray
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString

/**
 * Representation of an encrypted JSON Web Encryption object, consisting of its 5 parts: Header, encrypted key,
 * IV, ciphertext, authentication tag.
 *
 * See [RFC 7516](https://datatracker.ietf.org/doc/html/rfc7516)
 *
 * @see [JweDecrypted]
 */
data class JweEncrypted(
    val header: JweHeader,
    val headerAsParsed: ByteArray,
    val encryptedKey: ByteArray? = null,
    val iv: ByteArray,
    val ciphertext: ByteArray,
    val authTag: ByteArray
) {

    /** Encodes to JWS compact serialization (Base64-URL with dots). */
    fun serialize(): String = headerAsParsed.encodeToString(Base64UrlStrict) +
            ".${encryptedKey?.encodeToString(Base64UrlStrict) ?: ""}" +
            ".${iv.encodeToString(Base64UrlStrict)}" +
            ".${ciphertext.encodeToString(Base64UrlStrict)}" +
            ".${authTag.encodeToString(Base64UrlStrict)}"

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as JweEncrypted

        if (!headerAsParsed.contentEquals(other.headerAsParsed)) return false
        if (encryptedKey != null) {
            if (other.encryptedKey == null) return false
            if (!encryptedKey.contentEquals(other.encryptedKey)) return false
        } else if (other.encryptedKey != null) return false
        if (!iv.contentEquals(other.iv)) return false
        if (!ciphertext.contentEquals(other.ciphertext)) return false
        if (!authTag.contentEquals(other.authTag)) return false

        return true
    }

    override fun hashCode(): Int {
        var result = headerAsParsed.contentHashCode()
        result = 31 * result + (encryptedKey?.contentHashCode() ?: 0)
        result = 31 * result + iv.contentHashCode()
        result = 31 * result + ciphertext.contentHashCode()
        result = 31 * result + authTag.contentHashCode()
        return result
    }

    override fun toString(): String {
        return "JweEncrypted(header=$header," +
                " headerAsParsed=${headerAsParsed.encodeToString(Base64UrlStrict)}," +
                " encryptedKey=${encryptedKey?.encodeToString(Base64UrlStrict)}," +
                " iv=${iv.encodeToString(Base64UrlStrict)}," +
                " ciphertext=${ciphertext.encodeToString(Base64UrlStrict)}," +
                " authTag=${authTag.encodeToString(Base64UrlStrict)})"
    }


    companion object {
        /**
         * @throws SerializationException if [it] is no compact JWE, if its header does not decode, or if the header's
         * `crit` is empty, holds a name twice, or names a parameter the header lacks (RFC 7516 Section 4.1.13)
         */
        @Throws(SerializationException::class)
        fun deserialize(it: String): JweEncrypted = joseDecodingStep("JWE") {
            val stringList = it.replace("[^A-Za-z0-9-_.]".toRegex(), "").split(".")
            if (stringList.size != 5) throw IllegalArgumentException("not five parts in input: $it")
            val headerAsParsed = stringList[0].decodeToByteArray(Base64UrlStrict)
            val encryptedKey = stringList[1].decodeToByteArray(Base64UrlStrict)
            val iv = stringList[2].decodeToByteArray(Base64UrlStrict)
            val ciphertext = stringList[3].decodeToByteArray(Base64UrlStrict)
            val authTag = stringList[4].decodeToByteArray(Base64UrlStrict)
            val headerJson = joseCompliantSerializer.decodeFromString<JsonObject>(headerAsParsed.decodeToString())
            val _ = validateJwsCriticalHeaders(headerJson, null)
            val header = joseCompliantSerializer.decodeFromJsonElement<JweHeader>(headerJson)
            JweEncrypted(header, headerAsParsed, encryptedKey, iv, ciphertext, authTag)
        }
    }
}