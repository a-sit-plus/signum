package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.Enumeration
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.ShortWeierstrassCurve
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import at.asitplus.signum.indispensable.cosef.io.decodeIntOrText
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * COSE elliptic curve (`crv`), see the [COSE Elliptic Curves registry](https://www.iana.org/assignments/cose/cose.xhtml#elliptic-curves)
 * and RFC 9053 Section 7.1. Values are compared by identity; [entries] lists all of them.
 */
@Serializable(with = CoseEllipticCurveSerializer::class)
class CoseEllipticCurve private constructor(
    /** The name of this curve, as in [toString]: the name of its constant (such as `P256`). */
    val name: String,
    /** The COSE `crv` value. */
    val value: Int,
) {
    override fun toString(): String = name

    /** The corresponding [ECCurve]. */
    fun toEcCurve(): ShortWeierstrassCurve = when {
        this === P256 -> ECCurve.SECP_256_R_1
        this === P384 -> ECCurve.SECP_384_R_1
        this === P521 -> ECCurve.SECP_521_R_1
        else -> throw UnsupportedCryptoException("$this has no curve mapping")
    }
    //X25519(4),
    //X448(5),
    //Ed25519(6),
    //Ed448(7);

    val keyLengthBits
        get() = when {
            this === P256 -> 256
            this === P384 -> 384
            this === P521 -> 521
            else -> throw UnsupportedCryptoException("$this has no key length")
        }

    val coordinateLengthBytes
        get() = when {
            this === P256 -> 256 / 8
            this === P384 -> 384 / 8
            this === P521 -> 521 / 8
            else -> throw UnsupportedCryptoException("$this has no coordinate length")
        }

    val signatureLengthBytes
        get() = when {
            this === P256 -> 256 / 8
            this === P384 -> 384 / 8
            this === P521 -> 521 / 8
            else -> throw UnsupportedCryptoException("$this has no signature length")
        }

    companion object : Enumeration<CoseEllipticCurve> {
        /** NIST P-256 */
        val P256 = CoseEllipticCurve("P256", 1)

        /** NIST P-384 */
        val P384 = CoseEllipticCurve("P384", 2)

        /** NIST P-521 */
        val P521 = CoseEllipticCurve("P521", 3)

        override val entries: Set<CoseEllipticCurve> by lazy { linkedSetOf(P256, P384, P521) }

        @Deprecated("CoseEllipticCurve is no longer an enum", ReplaceWith("entries.toTypedArray()"))
        fun values(): Array<CoseEllipticCurve> = entries.toTypedArray()

        @Deprecated(
            "CoseEllipticCurve is no longer an enum",
            ReplaceWith(
                "entries.firstOrNull { it.name == name } ?: throw IllegalArgumentException(\"No CoseEllipticCurve named \$name\")"
            )
        )
        fun valueOf(name: String): CoseEllipticCurve =
            entries.firstOrNull { it.name == name } ?: throw IllegalArgumentException("No CoseEllipticCurve named $name")
    }
}

/** Maps this curve to its [CoseEllipticCurve]. Throws [UnsupportedCryptoException] for curves without a COSE mapping. */
fun ECCurve.toCoseCurve(): CoseEllipticCurve = when {
    this === ECCurve.SECP_256_R_1 -> CoseEllipticCurve.P256
    this === ECCurve.SECP_384_R_1 -> CoseEllipticCurve.P384
    this === ECCurve.SECP_521_R_1 -> CoseEllipticCurve.P521
    else -> throw UnsupportedCryptoException("$this has no COSE curve mapping")
}


/**
 * Serializes a [CoseEllipticCurve] as its integer `crv` value. Decoding yields `null` for a value that is not in
 * [CoseEllipticCurve.entries], and for a text string (`crv` is `int / tstr`, RFC 9053 Section 7.1), as [CoseKey] does.
 */
object CoseEllipticCurveSerializer : KSerializer<CoseEllipticCurve?> {

    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("CoseEllipticCurveSerializer", PrimitiveKind.INT)

    override fun serialize(encoder: Encoder, value: CoseEllipticCurve?) {
        value?.let { encoder.encodeInt(it.value) }
    }

    override fun deserialize(decoder: Decoder): CoseEllipticCurve? = decoder.decodeIntOrText(
        { decoded -> CoseEllipticCurve.entries.firstOrNull { it.value == decoded } },
        { null },
    )
}
