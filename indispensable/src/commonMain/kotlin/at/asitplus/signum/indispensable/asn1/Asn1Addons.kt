package at.asitplus.awesn1

import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.encoding.decode
import at.asitplus.catchingUnwrapped
import com.ionspin.kotlin.bignum.integer.BigInteger
import com.ionspin.kotlin.bignum.integer.Sign
import com.ionspin.kotlin.bignum.integer.util.fromTwosComplementByteArray
import com.ionspin.kotlin.bignum.integer.util.toTwosComplementByteArray
import org.kotlincrypto.random.CryptoRand
import kotlin.experimental.and
import kotlin.experimental.or

private fun Asn1Integer.Sign.toBigIntegerSign() = when (this) {
    Asn1Integer.Sign.POSITIVE -> Sign.POSITIVE
    Asn1Integer.Sign.NEGATIVE -> Sign.NEGATIVE
}

private fun Sign.toAsn1IntegerSign() = when (this) {
    Sign.ZERO, Sign.POSITIVE -> Asn1Integer.Sign.POSITIVE
    Sign.NEGATIVE -> Asn1Integer.Sign.NEGATIVE
}

/** Converts the [Asn1Integer] to the corresponding [BigInteger]. */
fun Asn1Integer.toBigInteger(): BigInteger =
    BigInteger.fromByteArray(this.magnitude, this.sign.toBigIntegerSign())

/**
 * Converts the [Asn1Integer] to the corresponding [BigInteger], rejecting a magnitude longer than [maxOctets] before the
 * conversion. Use it for received integers that only identify or count something, such as serial numbers: their
 * length is up to the sender, and converting a huge one, or printing the result, takes time that grows faster than
 * the length.
 * @throws IllegalArgumentException if the magnitude is longer than [maxOctets]
 */
fun Asn1Integer.toBigInteger(maxOctets: Int): BigInteger {
    require(magnitude.size <= maxOctets) { "INTEGER has ${magnitude.size} octets, decoding accepts at most $maxOctets" }
    return toBigInteger()
}

/** Converts the [BigInteger] to the corresponding [Asn1Integer]. */
fun BigInteger.toAsn1Integer(): Asn1Integer =
    Asn1Integer.fromByteArray(this.toByteArray(), this.getSign().toAsn1IntegerSign())

/** Creates an INTEGER [Asn1Primitive] from [value] */
fun Asn1.Int(value: BigInteger) = value.encodeToAsn1Primitive()


/** Produces an INTEGER as [Asn1Primitive] */
fun BigInteger.encodeToAsn1Primitive() = Asn1Primitive(Asn1Element.Tag.INT, encodeToAsn1ContentBytes())


/** Encodes this number into a [ByteArray] using the same encoding as the [Asn1Primitive.content] property of an [Asn1Primitive] containing an ASN.1 INTEGER */
fun BigInteger.encodeToAsn1ContentBytes() = toTwosComplementByteArray()

/**
 * Decode the [Asn1Primitive] as a [BigInteger]. [assertTag] defaults to [Asn1Element.Tag.INT], but can be
 * overridden (for implicitly tagged integers, for example)
 * @throws [Asn1Exception] on invalid input
 */
@Throws(Asn1Exception::class)
fun Asn1Primitive.decodeToBigInteger(assertTag: Asn1Element.Tag = Asn1Element.Tag.INT) =
    runRethrowing { decode(assertTag) { BigInteger.decodeFromAsn1ContentBytes(it) } }

/** Exception-free version of [decodeToBigInteger] */
@Suppress("NOTHING_TO_INLINE")
inline fun Asn1Primitive.decodeToBigIntegerOrNull(assertTag: Asn1Element.Tag = Asn1Element.Tag.INT) =
    catchingUnwrapped { decodeToBigInteger(assertTag) }.getOrNull()

/**
 * Decodes a [BigInteger] from [bytes] assuming the same encoding as the [Asn1Primitive.content] property of an [Asn1Primitive] containing an ASN.1 INTEGER
 */
@Throws(Asn1Exception::class)
fun BigInteger.Companion.decodeFromAsn1ContentBytes(bytes: ByteArray): BigInteger =
    runRethrowing { fromTwosComplementByteArray(bytes) }

/**
 * Generates a random ASN.1 integer that adheres to DER minimal encoding constraints
 * using a specified number of bytes.
 *
 * @param nBytes The number of two's complement bytes to use for representing the random integer. Must be positive. Excludes tag and length bytes needed for ASN.1 encoding
 * @return An [Asn1Integer] generated from the specified number of bytes, encoded in two's complement format.
 *         Ensures compliance with DER minimum integer encoding constraints.
 * @throws IllegalArgumentException if [nBytes] is not greater than zero.
 */
fun CryptoRand.nextBigInteger(nBytes: Int): BigInteger {
    require(nBytes > 0) { "nBytes must be positive" }
    return ByteArray(nBytes)
        .also { nextBytes(it) }
        .let(BigInteger::fromTwosComplementByteArray)
}

fun CryptoRand.nextAsn1Integer(nBytes: Int) =
    nextBigInteger(nBytes).toAsn1Integer()

/**
 * Generates a random positive ASN.1 integer that adheres to DER minimal encoding constraints
 * using a specified number of bytes.
 *
 * @param nBytes The number of two's complement bytes to use for representing the random integer. Must be positive. Excludes tag and length bytes needed for ASN.1 encoding
 * @return An [Asn1Integer.Positive] generated from the specified number of bytes, encoded in two's complement format.
 *         Ensures compliance with DER minimum integer encoding constraints.
 * @throws IllegalArgumentException if [nBytes] is not greater than zero.
 */
tailrec fun CryptoRand.nextPositiveBigInteger(nBytes: Int): BigInteger {
    require(nBytes > 0) { "nBytes must be positive" }
    return ByteArray(nBytes)
        .also { nextBytes(it) }
        .also { it[0] = it[0] and 0x7f }
        .let(BigInteger::fromTwosComplementByteArray)
        .also {
            if (it.isZero()) return nextPositiveBigInteger(nBytes)
            /** tail recursion */
        }
}

fun CryptoRand.nextPositiveAsn1Integer(nBytes: Int) =
    nextPositiveBigInteger(nBytes).toAsn1Integer() as Asn1Integer.Positive

/**
 * Generates a random negative ASN.1 integer that adheres to DER minimal encoding constraints
 * using a specified number of bytes.
 *
 * @param nBytes The number of two's complement bytes to use for representing the random integer. Must be positive. Excludes tag and length bytes needed for ASN.1 encoding
 * @return An [Asn1Integer.Positive] generated from the specified number of bytes, encoded in two's complement format.
 *         Ensures compliance with DER minimum integer encoding constraints.
 * @throws IllegalArgumentException if [nBytes] is not greater than zero.
 */
fun CryptoRand.nextNegativeBigInteger(nBytes: Int): BigInteger {
    return ByteArray(nBytes)
        .also { nextBytes(it) }
        .also { it[0] = it[0] or 0x80.toByte() }
        .let(BigInteger::fromTwosComplementByteArray)
}

fun CryptoRand.nextNegativeAsn1Integer(nBytes: Int) =
    nextNegativeBigInteger(nBytes).toAsn1Integer() as Asn1Integer.Negative

/** @return `true` if no two elements share the same [oid][Identifiable.oid]. */
fun Collection<Identifiable>.allDistinctByOids(): Boolean =
    distinctBy { it.oid }.size == size

/** X.520 DirectoryString */
fun Asn1String.isDirectoryString() =
    (this is Asn1String.UTF8 || this is Asn1String.Printable || this is Asn1String.Teletex ||
            this is Asn1String.BMP || this is Asn1String.Universal)
