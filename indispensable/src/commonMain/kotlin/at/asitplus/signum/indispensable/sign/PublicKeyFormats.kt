package at.asitplus.signum.indispensable.sign

import at.asitplus.awesn1.*
import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.awesn1.crypto.Sec1EcPublicKeyInfo
import at.asitplus.catchingUnwrapped
import at.asitplus.io.UVarInt
import at.asitplus.io.UVarInt.Companion.varint
import at.asitplus.signum.MalformedEncodingException
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.ShortWeierstrassCurve.Point
import at.asitplus.signum.indispensable.agree.KeyAgreementPublicValue
import at.asitplus.signum.indispensable.misc.ANSIECPrefix
import com.ionspin.kotlin.bignum.integer.BigInteger
import com.ionspin.kotlin.bignum.integer.Sign
import kotlinx.serialization.SerialName

/** RSA Public key */
class RsaPublicKey(
    /** modulus */
    val n: Asn1Integer.Positive,
    /** public exponent */
    val e: Asn1Integer.Positive,
) : PublicKey {

    override val sourceRepresentation = SourceRepresentationStorage()

    override val additionalProperties = mutableMapOf<String, String>()

    val bits = n.bitLength().let { Size.of(it) ?: throw IllegalArgumentException("Unsupported key size $it bits") }

    @Deprecated(message = "Use a BigInteger-capable constructor instead", level = DeprecationLevel.ERROR)
    constructor(n: ByteArray, e: Int) : this(
        Asn1Integer.fromUnsignedByteArray(n),
        Asn1Integer(e) as Asn1Integer.Positive
    )

    constructor(n: Asn1Integer, e: Asn1Integer) : this(n as Asn1Integer.Positive, e as Asn1Integer.Positive)
    constructor(n: BigInteger, e: BigInteger) : this(n.toAsn1Integer(), e.toAsn1Integer())
    constructor(n: BigInteger, e: UInt) : this(n.toAsn1Integer(), Asn1Integer(e))

    /** enum of supported RSA key sizes. For sanity checks! */
    enum class Size(val number: UInt) {
        RSA_512(512u),
        RSA_1024(1024u),
        RSA_2048(2048u),
        RSA_3027(3072u),
        RSA_4096(4096u),
        RSA_8192(8192u);

        companion object {
            fun of(numBits: UInt) = entries.find { it.number == numBits }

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

        @Deprecated("Use from pkcs1 directly", replaceWith = ReplaceWith("fromAsn1.PKCS1(input)"))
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
        inline fun fromCompressed(curve: ShortWeierstrassCurve, x: ByteArray, sign: Sign) =
            Point.fromCompressed(curve, x, sign).asPublicKey(true)

        /** Decodes key from big-endian X and sign of Y */
        @Suppress("NOTHING_TO_INLINE")
        inline fun fromCompressed(curve: ShortWeierstrassCurve, x: ByteArray, usePositiveY: Boolean) =
            Point.fromCompressed(curve, x, usePositiveY).asPublicKey(true)

        /** Decodes key from big-endian X and big-endian Y */
        @Suppress("NOTHING_TO_INLINE")
        inline fun fromUncompressed(curve: ShortWeierstrassCurve, x: ByteArray, y: ByteArray) =
            Point.fromUncompressed(curve, x, y).asPublicKey(false)

        /** Decodes a key from its ANSI X9.63 representation */
        @Throws(Throwable::class)
        fun fromAnsiX963Bytes(curve: ShortWeierstrassCurve, src: ByteArray): EcdsaPublicKey {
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

        @Deprecated("Use SecKeyRef.toPublicKey instead", ReplaceWith("fromAnsiX963Bytes(ECCurve.fromIosEncodedPublicKeyLength(src.size)!!, src)"))
        fun fromIosEncoded(src: ByteArray) =
            fromAnsiX963Bytes(
                ECCurve.fromIosEncodedPublicKeyLength(src.size)
                    ?: throw IllegalArgumentException("Unknown curve in iOS raw key"),
                src)

        val oid = KnownOIDs.ecPublicKey

    }
}

/**
 * Built-in [Asn1PublicKeyFormatProvider] and [ECCurveProvider] for RSA keys and the built-in curves.
 *
 * Decoding declines EC keys with explicit or unknown curve parameters, so that other providers can handle them. A
 * recognised key (RSA, or EC on a built-in named curve) with a malformed encoding throws [MalformedEncodingException].
 */
@OptIn(SignumInternals::class)
object IndispensableAsn1PublicKeyFormatsProvider : Asn1PublicKeyFormatProvider, ECCurveProvider {
    override val curves: Iterable<ECCurve>
        get() = BuiltInECCurve.entries

    override fun encodeToAsn1(value: PublicKey): SubjectPublicKeyInfo? = when (value) {
        is RsaPublicKey -> value.asn1.toRepresentation()
        is EcdsaPublicKey -> if (value.curve.isBuiltIn) value.asn1.toRepresentation() else null
        else -> null
    }

    override fun decodeFromAsn1(publicKeyInfo: SubjectPublicKeyInfo): PublicKey? = when(publicKeyInfo.algorithmOid) {
        EcdsaPublicKey.oid -> {
            // recognise the named curve before parsing: explicit (structured) or unknown curves belong to other providers
            val curveOid = when (val parameters = publicKeyInfo.algorithmParameters) {
                is Asn1Primitive -> declineOnMalformedPublicEncoding("EC SubjectPublicKeyInfo curve") { ObjectIdentifier.decodeFromTlv(parameters) }
                null -> throw MalformedEncodingException("EC SubjectPublicKeyInfo lacks curve parameters")
                else -> null
            }
            if (curveOid == null || BuiltInECCurve.entries.none { it.oid == curveOid }) null
            else declineOnMalformedPublicEncoding("EC SubjectPublicKeyInfo") {
                EcdsaPublicKey.fromAsn1.SEC1(Sec1EcPublicKeyInfo.of(publicKeyInfo, Signum.Der))
            }
        }
        RsaPublicKey.oid -> declineOnMalformedPublicEncoding("RSA SubjectPublicKeyInfo") { RsaPublicKey.fromAsn1(publicKeyInfo) }
        else -> null
    }

    override fun decodeFromDidKey(codec: UVarInt, keyBytes: ByteArray): PublicKey? = when(codec) {
        RsaPublicKey.DID_KEY_CODEC ->
            declineOnMalformedPublicEncoding("RSA did:key") { RsaPublicKey.fromAsn1.PKCS1(keyBytes) }
        EcdsaPublicKey.DID_KEY_CODEC_P256, UVarInt(0x1290u) ->
            declineOnMalformedPublicEncoding("P-256 did:key") { EcdsaPublicKey.fromAnsiX963Bytes(ECCurve.SECP_256_R_1, keyBytes) }
        EcdsaPublicKey.DID_KEY_CODEC_P384, UVarInt(0x1291u), UVarInt(8u) ->
            declineOnMalformedPublicEncoding("P-384 did:key") { EcdsaPublicKey.fromAnsiX963Bytes(ECCurve.SECP_384_R_1, keyBytes) }
        EcdsaPublicKey.DID_KEY_CODEC_P521, UVarInt(0x1292u) ->
            declineOnMalformedPublicEncoding("P-521 did:key") { EcdsaPublicKey.fromAnsiX963Bytes(ECCurve.SECP_521_R_1, keyBytes) }
        else -> null
    }
}
