@file:OptIn(ExperimentalForeignApi::class, HazardousMaterials::class)

package at.asitplus.signum.supreme.sign

import at.asitplus.signum.HazardousMaterials
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.nativeDigest
import at.asitplus.signum.indispensable.secKeyAlgorithmPreHashed
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureInput
import at.asitplus.signum.indispensable.suitableSecKeyAlgAndFormat
import at.asitplus.signum.internals.toNSData
import kotlinx.cinterop.ExperimentalForeignApi
import platform.Foundation.NSData
import platform.Security.SecKeyAlgorithm

/**
 * Turns the raw input of digest-less ECDSA ([algorithm] without a digest) into a digest of the curve's native digest
 * algorithm, and returns that algorithm with it.
 *
 * iOS has no SecKey algorithm for raw ECDSA. Its pre-hashed ECDSA algorithms (`kSecKeyAlgorithmECDSASignatureDigestX962SHA256`
 * and its siblings) perform only the EC operation, on a digest of exactly their digest's length. The raw input,
 * left-padded with zeros to that length, is such a digest: leading zeros do not change the integer that ECDSA derives
 * from its input (SEC 1 Section 4.1.3, step 5), so the result is the raw ECDSA operation on [this] input.
 *
 * @throws IllegalArgumentException if the input is longer than the curve's native digest
 * @throws IllegalStateException if the input is pre-hashed
 */
internal suspend fun SignatureInput.asNativeDigestForDigestlessEcdsa(
    algorithm: EcdsaAlgorithm,
    key: EcdsaPublicKey,
): Pair<EcdsaAlgorithm, SignatureInput> {
    require(algorithm.digest == null) { "$algorithm is not digest-less" }
    val native = key.curve.nativeDigest
    val raw = convertTo(null).checkedForDigestlessEcdsa(algorithm, key).data.single()
    val padded = ByteArray(native.outputLength.bytes.toInt() - raw.size) + raw
    return EcdsaAlgorithm(native, key.curve) to SignatureInput.unsafeCreate(padded, native)
}

/**
 * The SecKey algorithm with which [algorithm] signs [data] under [key], and the bytes to pass to it. Digest-less ECDSA
 * signs through the pre-hashed algorithm of the curve's native digest (see [asNativeDigestForDigestlessEcdsa]), and so
 * does ECDSA over a digest that iOS does not know, once the digest providers have computed it. Every other algorithm
 * uses [suitableSecKeyAlgAndFormat].
 */
internal suspend fun secKeySigningInput(
    algorithm: SignatureAlgorithm,
    key: PublicKey,
    data: SignatureInput,
): Pair<SecKeyAlgorithm, NSData> {
    if (algorithm is EcdsaAlgorithm && algorithm.digest == null && key is EcdsaPublicKey) {
        val (native, input) = data.asNativeDigestForDigestlessEcdsa(algorithm, key)
        return native.secKeyAlgorithmPreHashed to input.data.single().toNSData()
    }
    val (secKeyAlgorithm, format) = try {
        algorithm.suitableSecKeyAlgAndFormat
    } catch (x: UnsupportedCryptoException) {
        val digest = (algorithm as? EcdsaAlgorithm)?.digest
        if (digest == null || digest is WellKnownDigest || key !is EcdsaPublicKey) throw x
        // ECDSA uses the leftmost bits of a digest, as many as the curve's order has (SEC 1 Section 4.1.3, step 5).
        val hash = data.convertTo(digest).collapsed().data.single()
        val used = hash.copyOf(minOf(hash.size, key.curve.scalarLength.bytes.toInt()))
        return secKeySigningInput(EcdsaAlgorithm(null, key.curve), key, SignatureInput(used))
    }
    return secKeyAlgorithm to data.checkedForDigestlessEcdsa(algorithm, key)
        .convertTo(format).collapsed().data.single().toNSData()
}
