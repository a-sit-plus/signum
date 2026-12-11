package at.asitplus.signum.ecmath

import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PrimeFieldWeierstrassCurve
import at.asitplus.signum.indispensable.PrimeFieldWeierstrassCurve.Point
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.nativeDigest
import at.asitplus.signum.indispensable.isBuiltIn
import at.asitplus.signum.indispensable.requireBuiltIn
import com.ionspin.kotlin.bignum.integer.BigInteger
import com.ionspin.kotlin.bignum.integer.Sign
import com.ionspin.kotlin.bignum.modular.ModularBigInteger
import kotlinx.io.Buffer
import kotlinx.io.readByteArray
import org.kotlincrypto.random.CryptoRand
import kotlin.experimental.ExperimentalObjCRefinement
import kotlin.experimental.xor
import kotlin.jvm.JvmInline
import kotlin.native.HiddenFromObjC

private typealias HashToFieldFn = suspend (msg: Sequence<ByteArray>, count: Int) -> Array<ModularBigInteger>
private typealias MapToCurveFn = (ModularBigInteger) -> RFC9380.AffineCoordinates
/** RFC 9380 clear_cofactor: maps a point on the curve to a [Point] in its prime-order subgroup. Suite-specific (h_eff). */
private typealias ClearCofactorFn = (RFC9380.AffineCoordinates) -> Point
private typealias ExpandMessageFn = suspend (msg: Sequence<ByteArray>, domain: ByteArray, lenInBytes: Int) -> Buffer

/** RFC 9380 8.2ff */
private inline val PrimeFieldWeierstrassCurve.Z get(): ModularBigInteger {
    requireBuiltIn()
    val z = when (this) {
        ECCurve.SECP_256_R_1 -> -10
        ECCurve.SECP_384_R_1 -> -12
        ECCurve.SECP_521_R_1 -> -4
        else -> error("unreachable")
    }
    return BigInteger(z).toModularBigInteger(modulus)
}

@Suppress("NOTHING_TO_INLINE")
private inline fun ModularBigInteger.sqrt() =
    pow(modulus.plus(1).div(4))

@Suppress("NOTHING_TO_INLINE")
private inline val PrimeFieldWeierstrassCurve.c1 get() = this.modulus.minus(3).div(4)
@Suppress("NOTHING_TO_INLINE")
private inline val PrimeFieldWeierstrassCurve.c2 get() = (-Z).sqrt()

/** log2(modulus) * (3/2), this matches RFC9380 NIST curve suites, and also matches RFC9497 */
@Suppress("NOTHING_TO_INLINE")
private inline val ECCurve.L get(): Int {
    requireBuiltIn()
    return when (this) {
        ECCurve.SECP_256_R_1 -> 48
        ECCurve.SECP_384_R_1 -> 72
        ECCurve.SECP_521_R_1 -> 98
        else -> error("unreachable")
    }
}

/** per RFC9497 4.7.2.
 * @param L security parameter controlling the drift from uniform;
 *            defaults to `log2(modulus) * (3/2)`, which is the value used in RFC9497 */
fun ECCurve.randomScalar(L: Int = this.L) = CryptoRand.Default.nextBytes(ByteArray(L))
    .let { BigInteger.fromByteArray(it, Sign.POSITIVE).toModularBigInteger(this.order) }

/** clear_cofactor as multiplication by the curve's cofactor (h_eff = h, RFC 9380 Section 7). */
private fun clearCofactorTrivial(curve: PrimeFieldWeierstrassCurve): ClearCofactorFn {
    // Cofactor 1 only for built-ins: then every point on the curve is a valid Point, and multiplying by 1 is a no-op.
    require(curve.cofactor == BigInteger.ONE) { "Trivial cofactor clearing requires cofactor 1, but $curve has ${curve.cofactor}" }
    return { c -> Point.fromXY(curve, c.x, c.y) }
}

private infix fun ByteArray.xor(other: ByteArray): ByteArray {
    check(this.size == other.size)
    return ByteArray(this.size) { i -> this[i] xor other[i] }
}

/** I2OSP (Integer To Octet String Primitive) for case len = 1 only */
@Suppress("NOTHING_TO_INLINE")
private inline fun i2ospForLen1(value: Byte): ByteArray = byteArrayOf(value)

/** I2OSP (Integer To Octet String Primitive) for case len = 1 only */
@Suppress("NOTHING_TO_INLINE")
private inline fun i2ospForLen1(value: Int): ByteArray {
    require (value in 0..0xff)
    return i2ospForLen1((value and 0xff).toByte())
}

/** I2OSP (Integer To Octet String Primitive) for case len = 2 only */
@Suppress("NOTHING_TO_INLINE")
private inline fun i2ospForLen2(value: Int): ByteArray {
    require(value in 0..0xffff)
    return byteArrayOf(((value shr 8) and 0xff).toByte(), (value and 0xff).toByte())
}

/** RFC9380: expand_message_xmd */
@Suppress("NOTHING_TO_INLINE")
private inline fun expandMessageXMD(digest: Digest): ExpandMessageFn {
    check(digest.outputLength.bitSpacing == 0u) { "RFC9380 requirement: b mod 8 = 0 " }
    check(digest.outputLength <= digest.inputBlockSize) { "RFC9380 requirement: b <= s" }
    val sInBytes = digest.inputBlockSize.bytes.toInt()
    val bInBytes = digest.outputLength.bytes.toInt()
    return { msg, domain, lenInBytes ->
        val ell = (lenInBytes.floorDiv(bInBytes) + if (lenInBytes.mod(bInBytes) != 0) 1 else 0).also {
            require (it <= 255) { "RFC 9380 requirement: ell <= 255"}
        }.toUByte()
        require(lenInBytes <= 65535) { "RFC 9380 requirement: len_in_bytes <= 65535" }
        require(domain.size <= 255) { "RFC 9380 requirement: len(DST) <= 255" }
        val domainPrime = domain + i2ospForLen1(domain.size)
        val zeroPad = ByteArray(sInBytes)
        val lenInBytesStr = i2ospForLen2(lenInBytes)
        val msgPrime = sequenceOf(zeroPad) + msg + sequenceOf(lenInBytesStr, i2ospForLen1(0x00), domainPrime)
        val b0 = digest.digest(msgPrime)
        val result = Buffer()
        var H = ByteArray(bInBytes)
        for (i in 1.toUByte()..ell) {
            H = digest.digest(sequenceOf(b0 xor H, i2ospForLen1(i.toByte()), domainPrime))
            result.write(H)
        }
        /* return */ result
    }
}

/** this only works for prime field curves (m = 1) */
private inline fun hashToFieldRFC9380ForPrimeField
            (crossinline em: ExpandMessageFn, p: BigInteger, L: Int, domain: ByteArray) : HashToFieldFn =
    { msg: Sequence<ByteArray>, count: Int ->
        val lenInBytes = count * L
        val uniformBytes = em(msg, domain, lenInBytes)
        /* return */ Array(count) {
            val tv = uniformBytes.readByteArray(L)
            BigInteger.fromByteArray(tv, Sign.POSITIVE).toModularBigInteger(p)
        }
    }

private inline fun hashToFieldRFC9380ForPrimeField
            (crossinline em: ExpandMessageFn, curve: PrimeFieldWeierstrassCurve, domain: ByteArray): HashToFieldFn =
    hashToFieldRFC9380ForPrimeField(em, curve.modulus, curve.L, domain)

@Suppress("NOTHING_TO_INLINE")
private inline fun sgn0ForPrimeFields(a: ModularBigInteger): Int = a.toBigInteger().mod(BigInteger.TWO).intValue()
/** RFC9380: appendix F.2.1.2. (sqrt_ratio_3mod4); only works for p mod 4 = 3 */
@Suppress("NOTHING_TO_INLINE")
private inline fun PrimeFieldWeierstrassCurve.sqrtRatio3mod4(u: ModularBigInteger, v: ModularBigInteger): Pair<Boolean, ModularBigInteger> {
    var tv1: ModularBigInteger; var tv2: ModularBigInteger; var tv3: ModularBigInteger;
    var y1: ModularBigInteger;  val y2: ModularBigInteger; val y: ModularBigInteger
    tv1 = v*v
    tv2 = u*v
    tv1 = tv1*tv2
    y1 = tv1.pow(c1)
    y1 = y1 * tv2
    y2 = y1 * c2
    tv3 = y1*y1
    tv3 = tv3*v
    val isQR = (tv3 == u)
    y = CMOV(y2, y1, isQR)
    return Pair(isQR, y)
}

/** this only works for weierstrass curves with A != 0, B != 0; taken from RFC9380 appendix F.2  */
@Suppress("NOTHING_TO_INLINE")
private inline fun mapToCurveSimplifiedSWUWeierstrassABNonZero(curve: PrimeFieldWeierstrassCurve)
        : MapToCurveFn
{
    val Z = curve.Z
    val A = curve.a
    val B = curve.b
    return { u: ModularBigInteger ->
        var tv1: ModularBigInteger; var tv2: ModularBigInteger; var tv3: ModularBigInteger
        var tv4: ModularBigInteger; var tv5: ModularBigInteger; var tv6: ModularBigInteger
        var x: ModularBigInteger; var y: ModularBigInteger
/*  1.*/tv1 = u*u
/*  2.*/tv1 = Z * tv1
/*  3.*/tv2 = tv1*tv1
/*  4.*/tv2 = tv2+tv1
/*  5.*/tv3 = tv2+1
/*  6.*/tv3 = B * tv3
/*  7.*/tv4 = CMOV(Z, -tv2, !tv2.isZero())
/*  8.*/tv4 = A * tv4
/*  9.*/tv2 = tv3*tv3
/* 10.*/tv6 = tv4*tv4
/* 11.*/tv5 = A * tv6
/* 12.*/tv2 = tv2 + tv5
/* 13.*/tv2 = tv2 * tv3
/* 14.*/tv6 = tv6 * tv4
/* 15.*/tv5 = B * tv6
/* 16.*/tv2 = tv2 + tv5
/* 17.*/  x = tv1 * tv3
/* 18.*/val (isGx1Square, y1) = curve.sqrtRatio3mod4(tv2, tv6)
/* 19.*/  y = tv1 * u
/* 20.*/  y = y * y1
/* 21.*/  x = CMOV(x, tv3, isGx1Square)
/* 22.*/  y = CMOV(y, y1, isGx1Square)
/* 23.*/val e1 = sgn0ForPrimeFields(u) == sgn0ForPrimeFields(y)
/* 24.*/  y = CMOV(-y, y, e1)
/* 25.*/  x = x / tv4
        /* return */ RFC9380.AffineCoordinates(x, y)
    }
}

/** RFC9380: encode_to_curve */
@Suppress("NOTHING_TO_INLINE")
private inline fun encodeToCurveComposition
            (crossinline htf: HashToFieldFn, crossinline mtc: MapToCurveFn, crossinline ccf: ClearCofactorFn) =
RFC9380.HashToEllipticCurve { msg: Sequence<ByteArray> ->
    val u = htf(msg, 1)
    val Q = mtc(u[0])
    val P = ccf(Q)
    /*return*/ P
}

/** RFC9380: hash_to_curve */
@Suppress("NOTHING_TO_INLINE")
private inline fun hashToCurveComposition
            (crossinline htf: HashToFieldFn, crossinline mtc: MapToCurveFn, crossinline ccf: ClearCofactorFn) =
RFC9380.HashToEllipticCurve { msg: Sequence<ByteArray> ->
    val u = htf(msg, 2)
    val Q0 = mtc(u[0])
    val Q1 = mtc(u[1])
    /* clear_cofactor(Q0 + Q1) = clear_cofactor(Q0) + clear_cofactor(Q1), since clearing is a scalar multiplication.
     * Clearing first keeps Q0 and Q1 as coordinates, as they need not lie in the prime-order subgroup. */
    val P = ccf(Q0) + ccf(Q1)
    /*return*/ P
}

@Suppress("NOTHING_TO_INLINE")
private inline fun <T> CMOV(a: T, b: T, c: Boolean) = if (c) b else a

/**
 * Hashing to elliptic curves and scalars per RFC 9380, for the built-in curves only.
 * Assumes curves over prime fields.
 */
object RFC9380 {
    /**
     * Affine coordinates of a point on a [PrimeFieldWeierstrassCurve] (over its prime field), as returned by
     * [map_to_curve_simple_swu]. Unlike a [Point], the point need not lie in the prime-order subgroup;
     * the suites map it there with clear_cofactor.
     */
    class AffineCoordinates(val x: ModularBigInteger, val y: ModularBigInteger)

    @JvmInline
    value class HashToECScalar(private val fn: HashToFieldFn) {
        suspend operator fun invoke(data: Sequence<ByteArray>) = fn(data, 1)[0]
        suspend operator fun invoke(data: ByteArray) = fn(sequenceOf(data), 1)[0]
        suspend operator fun invoke(data: Iterable<ByteArray>) = fn(data.asSequence(), 1)[0]
        suspend operator fun invoke(data: Sequence<ByteArray>, count: Int) = fn(data, count)
        suspend operator fun invoke(data: ByteArray, count: Int) = fn(sequenceOf(data), count)
        suspend operator fun invoke(data: Iterable<ByteArray>, count: Int) = fn(data.asSequence(), count)
    }

    @JvmInline
    value class HashToEllipticCurve(private val fn: suspend (Sequence<ByteArray>)->Point) {
        suspend operator fun invoke(data: Sequence<ByteArray>) = fn(data)
        suspend operator fun invoke(data: ByteArray) = fn(sequenceOf(data))
        suspend operator fun invoke(data: Iterable<ByteArray>) = fn(data.asSequence())
    }

    /** the hash_to_field construction as specified in RFC9380;
     *   Usage: `hash_to_field(params)(input)`
     *  @see ECCurve.hashToScalar
     *  @see expand_message_xmd */
    fun hash_to_field(expandMessage: ExpandMessageFn, p: BigInteger, L: Int, domain: ByteArray) =
        HashToECScalar(hashToFieldRFC9380ForPrimeField(expandMessage, p, L, domain))

    /** the hash_to_field construction as specified in RFC9380;
     *   Usage: `hash_to_field(params)(input)`
     *
     *  Note that this produces an element of the underlying field (mod [PrimeFieldWeierstrassCurve.modulus]).<br/>
     *   It does **not** produce a random scalar multiplier (mod [ECCurve.order]).
     *
     *  @see ECCurve.hashToScalar */
    fun hash_to_field(expandMessage: ExpandMessageFn, curve: ECCurve, domain: ByteArray): HashToECScalar =
        HashToECScalar(hashToFieldRFC9380ForPrimeField(expandMessage, curve.requireBuiltIn(), domain))

    /** the expand_message_xmd function as specified in RFC9380;
     *   Usage: `expand_message_xmd(params)(input)` */
    fun expand_message_xmd(digest: Digest) =
        expandMessageXMD(digest)

    /**
     * the map_to_curve_simple_swu function as specified in RFC9380.
     *
     * Returns [AffineCoordinates] rather than a [Point]: the mapped point need not lie in the prime-order subgroup
     * until clear_cofactor maps it there.
     */
    fun map_to_curve_simple_swu(curve: ECCurve): MapToCurveFn =
        mapToCurveSimplifiedSWUWeierstrassABNonZero(curve.requireBuiltIn())

    /** The P256_XMD:SHA-256_SSWU_RO_ suite as defined in RFC9380;
     *   Usage: `suite(dst)(input)`
     *  @see ECCurve.hashToCurve */
    @OptIn(ExperimentalObjCRefinement::class)
    @HiddenFromObjC
    fun `P256_XMD∶SHA-256_SSWU_RO_`(domain: ByteArray) =
        hashToCurveComposition(
            hashToFieldRFC9380ForPrimeField(expandMessageXMD(Digest.SHA256), ECCurve.SECP_256_R_1, domain),
            mapToCurveSimplifiedSWUWeierstrassABNonZero(ECCurve.SECP_256_R_1),
            clearCofactorTrivial(ECCurve.SECP_256_R_1))

    /** The P256_XMD:SHA-256_SSWU_NU_ suite as defined in RFC9380;
     *   Usage: `suite(dst)(input)`
     *  @see ECCurve.hashToCurve */
    @OptIn(ExperimentalObjCRefinement::class)
    @HiddenFromObjC
    fun `P256_XMD∶SHA-256_SSWU_NU_`(domain: ByteArray) =
        encodeToCurveComposition(
            hashToFieldRFC9380ForPrimeField(expandMessageXMD(Digest.SHA256), ECCurve.SECP_256_R_1, domain),
            mapToCurveSimplifiedSWUWeierstrassABNonZero(ECCurve.SECP_256_R_1),
            clearCofactorTrivial(ECCurve.SECP_256_R_1))

    /** The P384_XMD:SHA-384_SSWU_RO_ suite as defined in RFC9380;
     *   Usage: `suite(dst)(input)`
     *  @see ECCurve.hashToCurve */
    @OptIn(ExperimentalObjCRefinement::class)
    @HiddenFromObjC
    fun `P384_XMD∶SHA-384_SSWU_RO_`(domain: ByteArray) =
        hashToCurveComposition(
            hashToFieldRFC9380ForPrimeField(expandMessageXMD(Digest.SHA384), ECCurve.SECP_384_R_1, domain),
            mapToCurveSimplifiedSWUWeierstrassABNonZero(ECCurve.SECP_384_R_1),
            clearCofactorTrivial(ECCurve.SECP_384_R_1))

    /** The P384_XMD:SHA-384_SSWU_NU_ suite as defined in RFC9380;
     *   Usage: `suite(dst)(input)`
     *  @see ECCurve.hashToCurve */
    @OptIn(ExperimentalObjCRefinement::class)
    @HiddenFromObjC
    fun `P384_XMD∶SHA-384_SSWU_NU_`(domain: ByteArray) =
        encodeToCurveComposition(
            hashToFieldRFC9380ForPrimeField(expandMessageXMD(Digest.SHA384), ECCurve.SECP_384_R_1, domain),
            mapToCurveSimplifiedSWUWeierstrassABNonZero(ECCurve.SECP_384_R_1),
            clearCofactorTrivial(ECCurve.SECP_384_R_1))

    /** The P521_XMD:SHA-512_SSWU_RO_ suite as defined in RFC9380;
     *   Usage: `suite(dst)(input)`
     *  @see ECCurve.hashToCurve */
    @OptIn(ExperimentalObjCRefinement::class)
    @HiddenFromObjC
    fun `P521_XMD∶SHA-512_SSWU_RO_`(domain: ByteArray) =
        hashToCurveComposition(
            hashToFieldRFC9380ForPrimeField(expandMessageXMD(Digest.SHA512), ECCurve.SECP_521_R_1, domain),
            mapToCurveSimplifiedSWUWeierstrassABNonZero(ECCurve.SECP_521_R_1),
            clearCofactorTrivial(ECCurve.SECP_521_R_1))

    /** The P521_XMD:SHA-512_SSWU_NU_ suite as defined in RFC9380;
     *   Usage: `suite(dst)(input)`
     *  @see ECCurve.hashToCurve */
    @OptIn(ExperimentalObjCRefinement::class)
    @HiddenFromObjC
    fun `P521_XMD∶SHA-512_SSWU_NU_`(domain: ByteArray) =
        encodeToCurveComposition(
            hashToFieldRFC9380ForPrimeField(expandMessageXMD(Digest.SHA512), ECCurve.SECP_521_R_1, domain),
            mapToCurveSimplifiedSWUWeierstrassABNonZero(ECCurve.SECP_521_R_1),
            clearCofactorTrivial(ECCurve.SECP_521_R_1))
}

/** Obtains a suitable secure hash-to-scalar function as defined in [RFC9380].
 * @param domain a suitable _domain separation tag_ (DST) for your use case;
 *                   this should be unique to this particular use case within your application!
 *                   see [RFC9380 3.1 Domain Separation Requirements](https://www.rfc-editor.org/rfc/rfc9380#name-domain-separation-requireme)
 *                      for guidance
 * @param L security parameter controlling the drift from uniform;
 *            defaults to `log2(modulus) * (3/2)`, which is the value used in RFC9380 suites
 * @return a function mapping arbitrary bytes to a scalar multiplier in [0, [ECCurve.order]) */
fun ECCurve.hashToScalar(domain: ByteArray, L: Int = this.L): RFC9380.HashToECScalar {
    requireBuiltIn()
    return RFC9380.HashToECScalar(when (this) {
    ECCurve.SECP_256_R_1, ECCurve.SECP_384_R_1, ECCurve.SECP_521_R_1 ->
        hashToFieldRFC9380ForPrimeField(expandMessageXMD(this.nativeDigest), this.order, L, domain)
    else -> error("unreachable")
    })
}

/** Obtains a suitable secure hash-to-curve suite as defined in [RFC9380].
 * @param domain a suitable _domain separation tag_ (DST) for your use case;
 *                   this should be unique to this particular use case within your application!
 *                   see [RFC9380 3.1 Domain Separation Requirements](https://www.rfc-editor.org/rfc/rfc9380#name-domain-separation-requireme)
 *                      for guidance
 * @return a function mapping arbitrary bytes to a point on the curve */
@Suppress("NOTHING_TO_INLINE")
inline fun ECCurve.hashToCurve(domain: ByteArray) = when {
    isBuiltIn -> when (this) {
    ECCurve.SECP_256_R_1 -> RFC9380.`P256_XMD∶SHA-256_SSWU_RO_`(domain)
    ECCurve.SECP_384_R_1 -> RFC9380.`P384_XMD∶SHA-384_SSWU_RO_`(domain)
    ECCurve.SECP_521_R_1 -> RFC9380.`P521_XMD∶SHA-512_SSWU_RO_`(domain)
    else -> error("unreachable")
    }
    else -> throw at.asitplus.signum.UnsupportedCryptoException("RFC 9380 is not supported for curve $name")
}
