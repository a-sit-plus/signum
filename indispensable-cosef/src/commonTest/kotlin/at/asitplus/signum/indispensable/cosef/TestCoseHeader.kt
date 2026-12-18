@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.io.Base16Strict
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.ByteString
import kotlinx.serialization.cbor.CborLabel

/**
 * Test fixture: a header model with every parameter of [CoseHeader], each under its registered label
 * (RFC 9052 Section 3.1, RFC 9360 Section 2, RFC 9596 Section 2, RFC 9597 Section 2). Applications define their own
 * header models; tests use this one wherever they need all common parameters.
 *
 * [equals] and [hashCode] compare the byte array parameters by content, and [certificateChain] as a set.
 */
@Serializable
internal data class TestCoseHeader(
    @CborLabel(1)
    @SerialName("alg")
    override val algorithm: CoseAlgorithm? = null,

    @CborLabel(2)
    @SerialName("crit")
    @Serializable(with = CriticalHeadersSerializer::class)
    override val crit: List<CoseIdentifier>? = null,

    @CborLabel(3)
    @SerialName("content type")
    override val contentType: CoseContentType? = null,

    @CborLabel(4)
    @SerialName("kid")
    @ByteString
    override val keyId: ByteArray? = null,

    @CborLabel(5)
    @SerialName("IV")
    @ByteString
    override val iv: ByteArray? = null,

    @CborLabel(6)
    @SerialName("Partial IV")
    @ByteString
    override val partialIv: ByteArray? = null,

    @CborLabel(33)
    @SerialName("x5chain")
    @Serializable(with = X5ChainSerializer::class)
    override val certificateChain: List<ByteArray>? = null,

    @CborLabel(16)
    @SerialName("typ")
    override val type: CoseContentType? = null,

    @CborLabel(34)
    @SerialName("x5t")
    override val certificateHash: CoseCertificateHash? = null,

    @CborLabel(35)
    @SerialName("x5u")
    override val certificateUrl: String? = null,

    @CborLabel(15)
    @SerialName("CWT Claims")
    override val cwtClaims: TestCwtClaims? = null,
) : CoseHeader {

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is TestCoseHeader) return false
        return algorithm == other.algorithm &&
                crit == other.crit &&
                contentType == other.contentType &&
                keyId.contentEquals(other.keyId) &&
                iv.contentEquals(other.iv) &&
                partialIv.contentEquals(other.partialIv) &&
                certificateChain.sameCertificates(other.certificateChain) &&
                type == other.type &&
                certificateHash == other.certificateHash &&
                certificateUrl == other.certificateUrl &&
                cwtClaims == other.cwtClaims
    }

    override fun hashCode(): Int {
        var result = algorithm?.hashCode() ?: 0
        result = 31 * result + (crit?.hashCode() ?: 0)
        result = 31 * result + (contentType?.hashCode() ?: 0)
        result = 31 * result + (keyId?.contentHashCode() ?: 0)
        result = 31 * result + (iv?.contentHashCode() ?: 0)
        result = 31 * result + (partialIv?.contentHashCode() ?: 0)
        result = 31 * result + (certificateChain?.sumOf { it.contentHashCode() } ?: 0)
        result = 31 * result + (type?.hashCode() ?: 0)
        result = 31 * result + (certificateHash?.hashCode() ?: 0)
        result = 31 * result + (certificateUrl?.hashCode() ?: 0)
        result = 31 * result + (cwtClaims?.hashCode() ?: 0)
        return result
    }

    override fun toString(): String = "TestCoseHeader(" +
            "algorithm=$algorithm, " +
            "crit=$crit, " +
            "contentType=$contentType, " +
            "keyId=${keyId?.encodeToString(Base16Strict)}, " +
            "iv=${iv?.encodeToString(Base16Strict)}, " +
            "partialIv=${partialIv?.encodeToString(Base16Strict)}, " +
            "certificateChain=${certificateChain?.joinToString { it.encodeToString(Base16Strict) }}, " +
            "type=$type, " +
            "certificateHash=$certificateHash, " +
            "certificateUrl=$certificateUrl, " +
            "cwtClaims=$cwtClaims" +
            ")"
}

private fun List<ByteArray>?.sameCertificates(other: List<ByteArray>?): Boolean = when {
    this == null || other == null -> this == null && other == null
    else -> all { mine -> other.any { it.contentEquals(mine) } } && other.all { theirs -> any { it.contentEquals(theirs) } }
}
