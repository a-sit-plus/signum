package at.asitplus.signum.indispensable.sign

import at.asitplus.awesn1.*
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.crypto.X509SignatureValue
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.declineOnMalformedPublicEncoding
import at.asitplus.signum.indispensable.BuiltInECCurve
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.SignatureFormatProvider
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.misc.BitLength
import at.asitplus.signum.indispensable.misc.max
import at.asitplus.signum.internals.ensureSize
import com.ionspin.kotlin.bignum.integer.BigInteger
import com.ionspin.kotlin.bignum.integer.Sign

/** An ECDSA [Signature], consisting of the integers [r] and [s]. */
sealed class EcdsaSignature
@Throws(IllegalArgumentException::class) private constructor(
    val r: BigInteger,
    val s: BigInteger,
) : Signature {

    override val sourceRepresentation = SourceRepresentationStorage()

    init {
        require(r.isPositive) { "r must be positive" }
        require(s.isPositive) { "s must be positive" }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is EcdsaSignature) return false
        return r == other.r && s == other.s
    }

    override fun toString() = humanReadableString

    override fun hashCode() = 31 * s.hashCode() + r.hashCode()

    class IndefiniteLength(
        r: BigInteger,
        s: BigInteger,
    ) : EcdsaSignature(r, s) {

        fun withScalarByteLength(l: UInt) =
            DefiniteLength(l, r, s)

        fun withCurve(c: ECCurve) =
            withScalarByteLength(c.scalarLength.bytes)

        fun guessCurve(): DefiniteLength {
            val minLength = max(BitLength.of(r), BitLength.of(s))
            val idx = curvesByScalarLength.binarySearchBy(minLength) { it.scalarLength }

            return withCurve(
                when {
                    idx >= 0 -> curvesByScalarLength[idx]
                    idx >= -curvesByScalarLength.size -> curvesByScalarLength[-1 - idx]
                    else -> throw IllegalArgumentException("No curve with bit length >= $minLength is supported")
                },
            )
        }

        override val joseBytes: ByteArray
            get() = throw UnsupportedCryptoException("Cannot convert indefinite length ECDSA signature to COSE/JOSE")

        companion object {
            private val curvesByScalarLength by lazy { BuiltInECCurve.entries.sortedBy { it.scalarLength } }
        }
    }

    class DefiniteLength @Throws(IllegalArgumentException::class) constructor(
        val scalarByteLength: UInt,
        r: BigInteger,
        s: BigInteger,
    ) : EcdsaSignature(r, s) {
        init {
            val max = scalarByteLength.toInt() * 8

            require(r.bitLength() <= max) {
                "r is ${r.bitLength()} bits long, expected at most ${scalarByteLength.toInt()} bytes ($max bits)"
            }

            require(s.bitLength() <= max) {
                "s is ${s.bitLength()} bits long, expected at most ${scalarByteLength.toInt()} bytes ($max bits)"
            }
        }

        val p1363Bytes by lazy {
            r.toByteArray().ensureSize(scalarByteLength) +
                    s.toByteArray().ensureSize(scalarByteLength)
        }

        override val joseBytes get() = p1363Bytes
    }

    companion object {

        fun fromRS(r: BigInteger, s: BigInteger) =
            IndefiniteLength(r, s)

        @Throws(IllegalArgumentException::class)
        fun fromP1363Bytes(sigBytes: ByteArray): DefiniteLength {
            require(sigBytes.size.rem(2) == 0) { "Raw signature has odd number of bytes" }
            val sz = sigBytes.size.div(2)
            return DefiniteLength(
                sz.toUInt(),
                r = BigInteger.fromByteArray(sigBytes.copyOfRange(0, sz), Sign.POSITIVE),
                s = BigInteger.fromByteArray(sigBytes.copyOfRange(sz, 2 * sz), Sign.POSITIVE),
            )
        }

        @Deprecated("renamed", replaceWith = ReplaceWith("fromP1363Bytes(input)"))
        fun fromRawBytes(input: ByteArray) = fromP1363Bytes(input)

        fun fromP1363Bytes(curve: ECCurve, input: ByteArray): DefiniteLength {
            val sz = curve.scalarLength.bytes.toInt()
            require(input.size == sz * 2)
            return fromP1363Bytes(input)
        }

        @Throws(IllegalArgumentException::class)
        @Deprecated("renamed", replaceWith = ReplaceWith("fromP1363Bytes(curve, input)"))
        fun fromRawBytes(curve: ECCurve, input: ByteArray) = fromP1363Bytes(curve, input)

        fun fromRawSignatureValue(sigBytes: ByteArray) =
            fromAsn1(X509SignatureValue(sigBytes))

        /** Parses a signature produced by the JCA digestwithECDSA algorithm. */
        @Deprecated("Renamed", replaceWith = ReplaceWith("fromRawSignatureValue(input)"))
        fun parseFromJca(input: ByteArray) =
            fromRawSignatureValue(input)

        /** Parses a signature produced by the JCA digestWithECDSAinP1363Format algorithm. */
        @Deprecated("Renamed", replaceWith = ReplaceWith("fromP1363Bytes(input)"))
        fun parseFromJcaP1363(input: ByteArray) =
            fromP1363Bytes(input)

    }
}

/** An RSA [Signature], consisting of its [rawBytes]. */
class RsaSignature(
    val rawBytes: ByteArray,
) : Signature {

    override val sourceRepresentation = SourceRepresentationStorage()

    override val joseBytes get() = rawBytes

    override fun hashCode(): Int = rawBytes.contentHashCode()

    override fun toString() = humanReadableString

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RsaSignature) return false
        return rawBytes.contentEquals(other.rawBytes)
    }

    companion object {
        fun fromRawSignatureValue(input: ByteArray) = RsaSignature(input)
        @Deprecated("Renamed", replaceWith = ReplaceWith("fromRawSignatureValue(input)"))
        fun parseFromJca(input: ByteArray) = fromRawSignatureValue(input)
    }
}

/**
 * Built-in [SignatureFormatProvider] for ECDSA and RSA signatures. Declines other algorithms; a malformed signature
 * value for a recognised algorithm throws [at.asitplus.signum.MalformedEncodingException].
 */
@OptIn(SignumInternals::class)
object IndispensableSignatureFormats : SignatureFormatProvider {
    override fun encodeToAsn1(value: Signature): X509SignatureValue? = when (value) {
        is EcdsaSignature -> at.asitplus.awesn1.crypto.EcdsaSigValue(value.r.toAsn1Integer(), value.s.toAsn1Integer()).toX509SignatureValue(Signum.Der)
        is RsaSignature -> X509SignatureValue(value.rawBytes)
        else -> null
    }

    override fun parseSignature(signatureAlgorithm: SignatureAlgorithm, signature: X509SignatureValue): Signature? = when (signatureAlgorithm) {
        is EcdsaAlgorithm -> declineOnMalformedPublicEncoding("ECDSA signature") {
            val parsedSig = EcdsaSignature.fromAsn1(signature)
            when (val crv = signatureAlgorithm.requiredCurve) {
                null -> parsedSig
                else -> parsedSig.withCurve(crv)
            }
        }
        is RsaAlgorithm -> declineOnMalformedPublicEncoding("RSA signature") { RsaSignature.fromAsn1(signature) }
        else -> null
    }

    override fun parseSignature(x509Algorithm: X509AlgorithmIdentifier, signature: X509SignatureValue) =
        when (x509Algorithm.oid) {

            KnownOIDs.sha1WithRSAEncryption, KnownOIDs.sha256WithRSAEncryption, KnownOIDs.sha384WithRSAEncryption,
            KnownOIDs.sha512WithRSAEncryption, KnownOIDs.rsaPSS
                -> declineOnMalformedPublicEncoding("RSA signature") { RsaSignature.fromAsn1(signature) }

            KnownOIDs.ecdsaWithSHA1, KnownOIDs.ecdsaWithSHA256, KnownOIDs.ecdsaWithSHA384, KnownOIDs.ecdsaWithSHA512
                -> declineOnMalformedPublicEncoding("ECDSA signature") { EcdsaSignature.fromAsn1(signature) }

            else -> null
        }
}
