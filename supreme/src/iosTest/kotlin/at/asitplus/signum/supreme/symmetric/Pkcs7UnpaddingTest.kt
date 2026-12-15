@file:OptIn(HazardousMaterials::class)

package at.asitplus.signum.supreme.symmetric

import at.asitplus.signum.HazardousMaterials
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.symmetric.from
import at.asitplus.signum.indispensable.symmetric.keyFrom
import at.asitplus.signum.indispensable.symmetric.sealedBox
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

/**
 * iOS strips PKCS #7 padding itself (CommonCrypto runs without padding). Every malformed padding, empty input
 * included, fails with IllegalArgumentException, as on the other paths of that function.
 */
val Pkcs7UnpaddingTest by matrixSuite {
    val secret = ByteArray(16) { it.toByte() }
    val raw = SymmetricEncryptionAlgorithm.AES_128.ECB_NOPADDING.keyFrom(secret)
    val padded = SymmetricEncryptionAlgorithm.AES_128.ECB.keyFrom(secret)

    /** Decrypts [plainBlocks] with padding, after encrypting them without, so that the padding is chosen freely. */
    suspend fun unpad(plainBlocks: ByteArray): ByteArray =
        SymmetricEncryptionAlgorithm.AES_128.ECB.sealedBox.from(raw.encrypt(plainBlocks).encryptedData).decrypt(padded)

    class Valid(val name: String, val block: ByteArray, val expected: ByteArray)
    "Correct padding is stripped" - {
        listOf(
            Valid("one padding byte", ByteArray(15) { 7 } + 1, ByteArray(15) { 7 }),
            Valid("a whole padding block", ByteArray(16) { 16 }, ByteArray(0)),
            Valid("eight padding bytes", ByteArray(8) { 3 } + ByteArray(8) { 8 }, ByteArray(8) { 3 }),
        ).asData(nameFn = { it.name }) test { case -> unpad(case.block) shouldBe case.expected }
    }

    class Invalid(val name: String, val block: ByteArray)
    "Malformed padding fails with IllegalArgumentException" - {
        listOf(
            Invalid("a zero padding length", ByteArray(15) { 7 } + 0),
            Invalid("a padding length beyond the block", ByteArray(15) { 7 } + 17),
            Invalid("a padding length of 255", ByteArray(15) { 7 } + 0xFF.toByte()),
            Invalid("an inconsistent padding byte", ByteArray(12) { 7 } + byteArrayOf(5, 4, 4, 4)),
        ).asData(nameFn = { it.name }) test { case -> shouldThrow<IllegalArgumentException> { unpad(case.block) } }

        "empty ciphertext fails like any other malformed padding" {
            shouldThrow<IllegalArgumentException> {
                SymmetricEncryptionAlgorithm.AES_128.ECB.sealedBox.from(ByteArray(0)).decrypt(padded)
            }
        }
    }

    "ECB without padding decrypts empty ciphertext to empty plaintext" {
        SymmetricEncryptionAlgorithm.AES_128.ECB_NOPADDING.sealedBox.from(ByteArray(0)).decrypt(raw) shouldBe ByteArray(0)
    }
}
