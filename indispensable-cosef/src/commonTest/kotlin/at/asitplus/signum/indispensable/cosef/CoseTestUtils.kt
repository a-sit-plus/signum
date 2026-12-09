package at.asitplus.signum.indispensable.cosef

import at.asitplus.awesn1.Asn1Integer
import at.asitplus.signum.indispensable.cosef.io.Base16Strict
import at.asitplus.signum.indispensable.sign.RsaPublicKey
import at.asitplus.signum.indispensable.sign.RsaSignature
import at.asitplus.signum.indispensable.sign.SignatureInput
import at.asitplus.signum.indispensable.sign.SignatureResult
import at.asitplus.signum.indispensable.sign.Signer
import io.matthewnelson.encoding.base16.Base16
import io.matthewnelson.encoding.core.Decoder.Companion.decodeToByteArray
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.Serializable

internal fun ByteArray.hex(): String = encodeToString(Base16Strict).uppercase()

internal fun String.hexBytes(): ByteArray = decodeToByteArray(Base16())

/** Payload of the RFC 9052 examples. */
internal val CONTENT: ByteArray get() = "This is the content.".encodeToByteArray()
internal const val CONTENT_HEX = "546869732069732074686520636F6E74656E742E"

/** `{1: -7}` */
internal val ES256_HEADER = TestCoseHeader(algorithm = CoseAlgorithm.Signature.ES256)
internal const val ES256_HEADER_HEX = "A10126"

/** `{1: -257}`. */
internal val RS256_HEADER = TestCoseHeader(algorithm = CoseAlgorithm.Signature.RS256)
internal const val RS256_HEADER_HEX = "A101390100"

/** `{1: 5}` */
internal val HS256_HEADER = TestCoseHeader(algorithm = CoseAlgorithm.MAC.HS256)
internal const val HS256_HEADER_HEX = "A10105"

internal val FAKE_SIGNATURE: ByteArray get() = "bar".encodeToByteArray()
internal val FAKE_TAG: ByteArray get() = "tag".encodeToByteArray()
internal val EXTERNAL_AAD: ByteArray get() = "11AA22BB33CC44DD55006699".hexBytes()

/**
 * An RS256 [Signer] that returns [FAKE_SIGNATURE] for every input, so that tests create messages through [CoseSigner]
 * without a signature provider. Its 2048-bit modulus is no real key: nothing it signs verifies.
 */
private class FakeRs256Signer : Signer {
    override val signatureAlgorithm = CoseAlgorithm.Signature.RS256.algorithm
    override val publicKey = RsaPublicKey(
        Asn1Integer.fromUnsignedByteArray(ByteArray(256) { 0x01 }.apply { this[0] = 0x80.toByte() }),
        Asn1Integer(65537),
    )
    override val mayRequireUserUnlock get() = false
    override suspend fun sign(data: SignatureInput) = SignatureResult.Success(RsaSignature(FAKE_SIGNATURE))
}

/** A [CoseSigner] that signs RS256 messages with [FAKE_SIGNATURE], see [FakeRs256Signer]. */
internal fun fakeRs256CoseSigner() = CoseSigner(FakeRs256Signer())

/** A typed payload, encoded as `{"content": …}`. */
@Serializable
data class DataClass(val content: String)
