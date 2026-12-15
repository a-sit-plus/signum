package at.asitplus.signum.supreme.symmetric

import at.asitplus.signum.HazardousMaterials
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.misc.bytes
import at.asitplus.signum.indispensable.symmetric.*
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm.AES
import at.asitplus.signum.internals.ImplementationError
import at.asitplus.signum.internals.swiftcall
import at.asitplus.signum.internals.toByteArray
import at.asitplus.signum.internals.toNSData
import at.asitplus.signum.supreme.symmetric.internal.ios.GCM
import kotlinx.cinterop.*
import platform.CoreCrypto.*

private fun BlockCipher<*, *>.addPKCS7Padding(plain: ByteArray): ByteArray {
    val blockBytes = blockSize.bytes.toInt()
    val diff = blockBytes - (plain.size % blockBytes)
    return plain + ByteArray(diff) { diff.toByte() }
}


/**
 * Strips PKCS #7 padding (RFC 5652 Section 6.3). The check takes the same time for every padding value: it reads the
 * whole last block and branches only on the combined result. It cannot hide whether the padding was valid, so
 * unauthenticated CBC remains a padding oracle wherever the caller reveals the failure.
 * @throws IllegalArgumentException if the input is empty, not a multiple of the block size, or not padded correctly
 */
private fun BlockCipher<*, *>.removePKCS7Padding(plainWithPadding: ByteArray): ByteArray {
    val blockBytes = blockSize.bytes.toInt()
    val size = plainWithPadding.size
    require(size > 0 && size % blockBytes == 0) { "Padded plaintext of $size bytes is not a whole number of blocks" }
    val paddingBytes = plainWithPadding[size - 1].toInt() and 0xFF
    // nonzero if the padding length is outside 1..blockBytes
    var bad = ((paddingBytes - 1) or (blockBytes - paddingBytes)) ushr 31
    for (i in 1..blockBytes) {
        // 1 for the bytes the padding claims (i <= paddingBytes), 0 for the rest of the block
        val inPadding = ((paddingBytes - i) ushr 31) xor 1
        bad = bad or (inPadding * ((plainWithPadding[size - i].toInt() and 0xFF) xor paddingBytes))
    }
    require(bad == 0) { "Invalid PKCS #7 padding" }
    return plainWithPadding.copyOf(size - paddingBytes)
}


internal object AESIOS {
    @OptIn(ExperimentalForeignApi::class, HazardousMaterials::class)
    fun <E: AES<*, *>> encrypt(
        alg: E,
        data: ByteArray,
        key: ByteArray,
        nonce: ByteArray?,
        aad: ByteArray?
    ): SealedBox<E> = when (alg) {
        is AES.CBC.Unauthenticated -> {
            val bytes = cbcEcbCrypt(alg, encrypt = true, key, nonce, data, pad = true)
            alg.sealedBox.withNonce(nonce!!).from(bytes)
        }

        is AES.ECB -> {
            val bytes = cbcEcbCrypt(alg, encrypt = true, key, nonce, data, pad = true)
            alg.sealedBox.from(bytes)
        }
        is AES.ECB_NOPADDING -> {
            val bytes = cbcEcbCrypt(alg, encrypt = true, key, nonce, data, pad = false)
            alg.sealedBox.from(bytes)
        }

        is AES.WRAP.RFC3394 -> {
            val bytes = cbcEcbCrypt(alg, encrypt = true, key, nonce, data, pad = false)
            alg.sealedBox.from(bytes)
        }

        is AES.GCM -> {
            val ciphertext = GCM.encrypt(data.toNSData(), key.toNSData(), nonce?.toNSData(), aad?.toNSData())
                ?: throw IllegalStateException("Error from swift code!")
            alg.sealedBox.withNonce(ciphertext.iv().toByteArray()).from(
                ciphertext.ciphertext().toByteArray(),
                ciphertext.authTag().toByteArray()
            )
        }

        else -> throw UnsupportedCryptoException("Supreme does not support symmetric algorithm $alg")
    }

    internal fun gcmDecrypt(
        encryptedData: ByteArray,
        secretKey: ByteArray,
        nonce: ByteArray,
        authTag: ByteArray,
        authenticatedData: ByteArray?
    ): ByteArray = swiftcall {
        @OptIn(ExperimentalForeignApi::class)
        GCM.decrypt(
            encryptedData.toNSData(),
            secretKey.toNSData(),
            nonce.toNSData(),
            authTag.toNSData(),
            authenticatedData?.toNSData(),
            error
        )
    }.toByteArray()

    @OptIn(ExperimentalForeignApi::class, HazardousMaterials::class)
    internal fun cbcEcbCrypt(
        algorithm: SymmetricEncryptionAlgorithm.AES<*, out AuthCapability.Integrated>,
        encrypt: Boolean,
        secretKey: ByteArray,
        nonce: ByteArray?,
        data: ByteArray,
        pad: Boolean
    ): ByteArray {
        //padding check == size check at this point, regardless of whether pad is set!
        //WRAP is cursed!
        if (!encrypt && (algorithm !is AES.WRAP.RFC3394))
            require(data.size % algorithm.blockSize.bytes.toInt() == 0) { "Illegal data size: ${data.size}" }

        //better safe than sorry
        val keySize = when (secretKey.size) {
            SymmetricEncryptionAlgorithm.AES_128.keySize.bytes.toInt() -> kCCKeySizeAES128
            SymmetricEncryptionAlgorithm.AES_192.keySize.bytes.toInt() -> kCCKeySizeAES192
            SymmetricEncryptionAlgorithm.AES_256.keySize.bytes.toInt() -> kCCKeySizeAES256
            else -> throw ImplementationError("Illegal AES key size: ${secretKey.size}")
        }

        //must be CBC
        nonce?.let { nonce ->
            if (nonce.size != kCCBlockSizeAES128.toInt())
                throw ImplementationError("Illegal AES nonce length: ${nonce.size}")
        }

        if (Int.MAX_VALUE - kCCBlockSizeAES128.toInt() < data.size)
            throw ImplementationError("Input data too large: ${data.size}")

        val bytesEncrypted = ULongArray(1)
        //account for padding
        val destination = ByteArray(kCCBlockSizeAES128.toInt() + data.size)
        val result = destination.usePinned { output ->
            secretKey.usePinned { secretKey ->
                data.let { if (encrypt && pad) algorithm.addPKCS7Padding(it) else it }.usePinned { input ->
                    bytesEncrypted.usePinned { bytesEncrypted ->
                        when (algorithm) {
                            is AES.CBC.Unauthenticated, is AES.ECB, is AES.ECB_NOPADDING -> {
                                CCCrypt(
                                    (if (encrypt) kCCEncrypt else kCCDecrypt),
                                    (kCCAlgorithmAES),
                                    algorithm.iosOptions,
                                    secretKey.addressOf(0), keySize.toULong(),
                                    nonce?.refTo(0),
                                    // an empty array has no address; CommonCrypto takes no pointer for no input
                                    if (input.get().isEmpty()) null else input.addressOf(0), input.get().size.toULong(),
                                    output.addressOf(0), output.get().size.toULong(),
                                    bytesEncrypted.addressOf(0)
                                )
                            }

                            is AES.WRAP.RFC3394 -> {
                                //Why Apple, why???
                                bytesEncrypted.get()[0] = output.get().size.toULong()
                                //Why, Apple, Why are these separate operations and not parameterized as others???
                                if (encrypt) @Suppress("UNCHECKED_CAST") CCSymmetricKeyWrap(
                                    kCCWRAPAES,
                                    CCrfc3394_iv, CCrfc3394_ivLen,
                                    //Why, Apple, Why is it ubyte for wrap and byte for others???
                                    secretKey.addressOf(0) as CValuesRef<UByteVarOf<UByte>>, keySize.toULong(),
                                    input.addressOf(0) as CValuesRef<UByteVarOf<UByte>>, input.get().size.toULong(),
                                    output.addressOf(0) as CValuesRef<UByteVarOf<UByte>>, bytesEncrypted.addressOf(0)
                                )
                                else @Suppress("UNCHECKED_CAST") CCSymmetricKeyUnwrap(
                                    kCCWRAPAES,
                                    CCrfc3394_iv, CCrfc3394_ivLen,
                                    //why is it ubyte for wrap and byte for others???
                                    secretKey.addressOf(0) as CValuesRef<UByteVarOf<UByte>>, keySize.toULong(),
                                    input.addressOf(0) as CValuesRef<UByteVarOf<UByte>>, input.get().size.toULong(),
                                    output.addressOf(0) as CValuesRef<UByteVarOf<UByte>>, bytesEncrypted.addressOf(0)
                                )
                            }

                            else -> throw UnsupportedCryptoException("Supreme does not support symmetric algorithm $algorithm")
                        }
                    }
                }
            }
        }
        return when {
            (result != kCCSuccess) -> throw IllegalStateException("Invalid state returned by Core Foundation call: $result")
            else -> destination.sliceArray(0..<bytesEncrypted.first().toInt()/*remove superfluous bytes*/).let {
                if (!encrypt && pad) algorithm.removePKCS7Padding(it) else it
            }
        }
    }
}

val SymmetricEncryptionAlgorithm.AES<*, out AuthCapability.Integrated>.iosOptions: UInt
    get() = @OptIn(HazardousMaterials::class) when (this) {
        is AES.CBC.Unauthenticated, is AES.WRAP.RFC3394 -> 0u //no options (=manual padding).
        is AES.ECB, is AES.ECB_NOPADDING -> kCCOptionECBMode
        else -> throw UnsupportedCryptoException("Supreme does not support symmetric algorithm $this")
    }
