package at.asitplus.signum.supreme.sign

import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.nativeDigest
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureInput
import at.asitplus.signum.indispensable.misc.BitLength
import com.ionspin.kotlin.bignum.integer.BigInteger
import com.ionspin.kotlin.bignum.integer.Sign

/**
 * Takes the leftmost bits of the byte array, and converts them to an unsigned `BigInteger`.
 *
 * (This matches the ECDSA spec.)
 */
internal fun SignatureInput.asECDSABigInteger(length: BitLength): BigInteger {
    val target = length.bytes.toInt()
    val dataIt = data.iterator()
    var resultBytes = if(dataIt.hasNext()) dataIt.next() else byteArrayOf()
    while (resultBytes.size < target) {
        if (dataIt.hasNext()) resultBytes += dataIt.next().also { require(it.isNotEmpty()) }
        else break
    }
    if (resultBytes.size > target)
        resultBytes = resultBytes.copyOfRange(0, target)
    require(resultBytes.size <= target)

    return BigInteger.fromByteArray(resultBytes, Sign.POSITIVE).let {
        if ((resultBytes.size == target) && (length.bitSpacing != 0u))
            it.shr(length.bitSpacing.toInt())
        else
            it
    }
}

/**
 * Digest-less ECDSA ([algorithm] without a digest) takes its raw input as the digest. Every platform cuts a longer input
 * to its own limit and ignores the rest, so a signature would also cover any bytes appended to the input. This rejects
 * raw input longer than the curve's native digest (32, 48 and 64 bytes for P-256, P-384 and P-521), the limit all
 * platforms honour alike, and returns the input collapsed to one chunk. Any other input passes unchanged.
 *
 * @throws IllegalArgumentException if the raw input is too long
 */
internal fun SignatureInput.checkedForDigestlessEcdsa(algorithm: SignatureAlgorithm, key: PublicKey): SignatureInput {
    if (algorithm !is EcdsaAlgorithm || algorithm.digest != null || format != null || key !is EcdsaPublicKey) return this
    val collapsed = collapsed()
    val size = collapsed.data.single().size
    val limit = key.curve.nativeDigest.outputLength.bytes.toInt()
    require(size <= limit) { "Digest-less ECDSA on ${key.curve} signs at most $limit bytes of input, got $size" }
    return collapsed
}
