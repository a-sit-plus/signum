package at.asitplus.signum.indispensable.sign

import at.asitplus.awesn1.*
import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.awesn1.crypto.Sec1EcPublicKeyInfo
import at.asitplus.catchingUnwrapped
import at.asitplus.io.UVarInt
import at.asitplus.io.UVarInt.Companion.varint
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.PrimeFieldWeierstrassCurve.Point
import at.asitplus.signum.indispensable.agree.KeyAgreementPublicValue
import at.asitplus.signum.indispensable.misc.ANSIECPrefix
import com.ionspin.kotlin.bignum.integer.BigInteger
import com.ionspin.kotlin.bignum.integer.Sign
import kotlinx.serialization.SerialName

/**
 * RSA Public key.
 *
 * The constructor checks what every RSA public key satisfies: the modulus [n] is odd, the exponent [e] is odd, and
 * `3 ≤ e < n` (RFC 8017 Section 3.1). It does not check that [n] is a product of two primes; nothing can.
 *
 * @throws IllegalArgumentException if [n] or [e] violates these constraints, or [n] has an unsupported size
 */
class RsaPublicKey(
    /** modulus */
    val n: Asn1Integer.Positive,
    /** public exponent */
    val e: Asn1Integer.Positive,
) : PublicKey {

    override val sourceRepresentation = SourceRepresentationStorage()

    override val additionalProperties = mutableMapOf<String, String>()

    val bits = n.bitLength().let { Size.of(it) ?: throw IllegalArgumentException("Unsupported key size $it bits") }

    init {
        require(n.magnitude.last().toInt() and 1 == 1) { "The RSA modulus must be odd" }
        require(e.magnitude.last().toInt() and 1 == 1) { "The RSA public exponent must be odd" }
        val exponent = e.toBigInteger()
        require(exponent >= THREE && exponent < n.toBigInteger()) { "The RSA public exponent must be in [3, n)" }
    }

    @Deprecated(message = "Use a BigInteger-capable constructor instead", level = DeprecationLevel.ERROR)
    constructor(n: ByteArray, e: Int) : this(
        Asn1Integer.fromUnsignedByteArray(n),
        Asn1Integer(e).positive("public exponent")
    )

    /** @throws IllegalArgumentException if [n] or [e] is not positive, or violates the constraints of the class */
    constructor(n: Asn1Integer, e: Asn1Integer) : this(n.positive("modulus"), e.positive("public exponent"))
    constructor(n: BigInteger, e: BigInteger) : this(n.toAsn1Integer(), e.toAsn1Integer())
    constructor(n: BigInteger, e: UInt) : this(n.toAsn1Integer(), Asn1Integer(e))

    /** enum of supported RSA key sizes. For sanity checks! */
    enum class Size(val number: UInt) {
        RSA_512(512u),
        RSA_1024(1024u),
        RSA_2048(2048u),
        RSA_3072(3072u),
        RSA_4096(4096u),
        RSA_8192(8192u);

        companion object {
            fun of(numBits: UInt) = entries.find { it.number == numBits }

            @Deprecated("Misspelled", ReplaceWith("RsaPublicKey.Size.RSA_3072", "at.asitplus.signum.indispensable.sign.RsaPublicKey"))
            val RSA_3027 get() = RSA_3072

            val oid = KnownOIDs.rsaEncryption
        }
    }

    override val didCodec get() = DID_KEY_CODEC
    override val didKeyBytes get() = this@RsaPublicKey.asn1.pkcs1.toDer()

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RsaPublicKey) return false
        return n == other.n && e == other.e
    }

    override fun hashCode(): Int {
        var result = n.hashCode()
        result = 31 * result + e.hashCode()
        return result
    }

    override fun toString(): String = "RSA(n=$n, e=$e)"

    companion object {
        val DID_KEY_CODEC = 0x1205u.varint

        @Deprecated("Use from pkcs1 directly", replaceWith = ReplaceWith("fromAsn1.PKCS1(input)", "at.asitplus.signum.indispensable.fromAsn1"))
        fun fromIosEncoded(input: ByteArray) = fromAsn1.PKCS1(input)

        // on companion to prevent platform signature clashes with JVM
        @Suppress("NOTHING_TO_INLINE")
        inline operator fun invoke(n: BigInteger, e: Int) =
            RsaPublicKey(n, e.also { require(it > 0) }.toUInt())

        val oid = KnownOIDs.rsaEncryption
    }
}

/**
 * ECDSA public key representation
 * The properties and constructor params are exactly what their names suggest
 * @see Companion.asPublicKey
 */
@SerialName("EC")
class EcdsaPublicKey(
    /** Like every [Point], [publicPoint] lies in the prime-order subgroup of its curve. */
    val publicPoint: Point.Normalized,
    // TODO: remove this once COSE/JOSE are source formats
    val preferCompressedRepresentation: Boolean,
) : PublicKey, KeyAgreementPublicValue.ECDH {

    override val sourceRepresentation = SourceRepresentationStorage()

    override val additionalProperties = mutableMapOf<String, String>()

    override fun asPublicKey() = this

    val curve get() = publicPoint.curve
    val x get() = publicPoint.x
    val xBytes get() = publicPoint.xBytes
    val y get() = publicPoint.y
    val yBytes get() = publicPoint.yBytes
    val yCompressed get() = publicPoint.yCompressed

    /** ANSI X9.63 encoding (as used in the X.509 signatureValue) */
    // TODO: should this end up being a source format?
    fun toAnsiX963Encoded(useCompressed: Boolean = preferCompressedRepresentation): ByteArray =
        when (useCompressed) {
            true -> ANSIECPrefix.forSign(yCompressed) + xBytes
            false -> ANSIECPrefix.UNCOMPRESSED + xBytes + yBytes
        }

    override val didCodec get() = when (this.curve) {
        ECCurve.SECP_256_R_1 -> DID_KEY_CODEC_P256
        ECCurve.SECP_384_R_1 -> DID_KEY_CODEC_P384
        ECCurve.SECP_521_R_1 -> DID_KEY_CODEC_P521
        else -> throw at.asitplus.signum.UnsupportedCryptoException("DID key encoding does not support ${curve.name}")
    }
    override val didKeyBytes get() = toAnsiX963Encoded(useCompressed = true)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as EcdsaPublicKey

        return (this.publicPoint == other.publicPoint)
    }

    override fun hashCode() =
        publicPoint.hashCode()

    companion object {

        val DID_KEY_CODEC_P256 = 0x1200u.varint
        val DID_KEY_CODEC_P384 = 0x1201u.varint
        val DID_KEY_CODEC_P521 = 0x1202u.varint

        fun Point.asPublicKey(preferCompressed: Boolean = false): EcdsaPublicKey {
            return EcdsaPublicKey(this.normalize(), preferCompressed)
        }

        /** Decodes key from big-endian X and sign of Y */
        @Suppress("NOTHING_TO_INLINE")
        inline fun fromCompressed(curve: PrimeFieldWeierstrassCurve, x: ByteArray, sign: Sign) =
            Point.fromCompressed(curve, x, sign).asPublicKey(true)

        /** Decodes key from big-endian X and sign of Y */
        @Suppress("NOTHING_TO_INLINE")
        inline fun fromCompressed(curve: PrimeFieldWeierstrassCurve, x: ByteArray, usePositiveY: Boolean) =
            Point.fromCompressed(curve, x, usePositiveY).asPublicKey(true)

        /** Decodes key from big-endian X and big-endian Y */
        @Suppress("NOTHING_TO_INLINE")
        inline fun fromUncompressed(curve: PrimeFieldWeierstrassCurve, x: ByteArray, y: ByteArray) =
            Point.fromUncompressed(curve, x, y).asPublicKey(false)

        /** Decodes a key from its ANSI X9.63 representation */
        @Throws(Throwable::class)
        fun fromAnsiX963Bytes(curve: PrimeFieldWeierstrassCurve, src: ByteArray): EcdsaPublicKey {
            val numBytes = curve.coordinateLength.bytes.toInt()

            val prefix = catchingUnwrapped { ANSIECPrefix.fromPrefixByte(src[0]) }
                .getOrElse { throw IllegalArgumentException("Invalid X9.63 EC key format") }

            if (prefix.isUncompressed) {
                require(src.size == (2 * numBytes + 1))
                val x = src.copyOfRange(1, numBytes + 1)
                val y = src.copyOfRange(numBytes + 1, 2 * numBytes + 1)
                return fromUncompressed(curve, x, y)
            } else {
                require(src.size == (numBytes + 1))
                val x = src.copyOfRange(1, src.size)
                return fromCompressed(curve, x, prefix.compressionSign)
            }
        }

        @Deprecated(
            "Decode the ANSI X9.63 bytes with fromAnsiX963Bytes, or convert a SecKeyRef with toPublicKey on iOS",
            ReplaceWith(
                "fromAnsiX963Bytes(ECCurve.fromIosEncodedPublicKeyLength(src.size)!!, src)",
                "at.asitplus.signum.indispensable.ECCurve",
                "at.asitplus.signum.indispensable.fromIosEncodedPublicKeyLength"
            )
        )
        fun fromIosEncoded(src: ByteArray) =
            fromAnsiX963Bytes(
                ECCurve.fromIosEncodedPublicKeyLength(src.size)
                    ?: throw IllegalArgumentException("Unknown curve in iOS raw key"),
                src)

        val oid = KnownOIDs.ecPublicKey

    }
}

/** Built-in [Asn1PublicKeyFormatProvider] for RSA keys and EC keys on the built-in curves. */
object IndispensableAsn1PublicKeyFormatsProvider : Asn1PublicKeyFormatProvider {
    override fun encodeToAsn1(value: PublicKey): SubjectPublicKeyInfo? = when (value) {
        is RsaPublicKey -> value.asn1.toRepresentation()
        is EcdsaPublicKey -> if (value.curve.isBuiltIn) value.asn1.toRepresentation() else null
        else -> null
    }

    override fun decodeFromAsn1(publicKeyInfo: SubjectPublicKeyInfo) = when(publicKeyInfo.algorithmOid) {
        EcdsaPublicKey.oid -> {
            val spki = Sec1EcPublicKeyInfo.of(publicKeyInfo, Signum.Der)
            if (BuiltInECCurve.entries.none { it.oid == spki.curveOid }) null
            else EcdsaPublicKey.fromAsn1.SEC1(spki)
        }
        RsaPublicKey.oid -> RsaPublicKey.fromAsn1(publicKeyInfo)
        else -> null
    }

    override fun decodeFromDidKey(codec: UVarInt, keyBytes: ByteArray) = when(codec) {
        RsaPublicKey.DID_KEY_CODEC ->
            RsaPublicKey.fromAsn1.PKCS1(keyBytes)
        EcdsaPublicKey.DID_KEY_CODEC_P256 ->
            EcdsaPublicKey.fromAnsiX963Bytes(ECCurve.SECP_256_R_1, keyBytes)
        EcdsaPublicKey.DID_KEY_CODEC_P384 ->
            EcdsaPublicKey.fromAnsiX963Bytes(ECCurve.SECP_384_R_1, keyBytes)
        EcdsaPublicKey.DID_KEY_CODEC_P521 ->
            EcdsaPublicKey.fromAnsiX963Bytes(ECCurve.SECP_521_R_1, keyBytes)
        else -> null
    }
}

private val THREE = BigInteger(3)

private fun Asn1Integer.positive(name: String): Asn1Integer.Positive =
    this as? Asn1Integer.Positive ?: throw IllegalArgumentException("The RSA $name must be positive")
