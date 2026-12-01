package at.asitplus.signum.indispensable

import at.asitplus.awesn1.runRethrowing
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.crypto.Pkcs1RsaPublicKeyInfo
import at.asitplus.awesn1.crypto.Pkcs1RsaPublicKeyInfo.Companion.from
import at.asitplus.awesn1.crypto.Sec1EcPublicKeyInfo
import at.asitplus.awesn1.crypto.Sec1EcPublicKeyInfo.Companion.from
import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.io.UVarInt
import at.asitplus.signum.runCatchingNonFatal
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.Asn1EncodingHelpers.asn1Decoders
import at.asitplus.signum.indispensable.Asn1EncodingHelpers.asn1Encoders
import at.asitplus.signum.indispensable.Asn1EncodingHelpers.withAlternativePemDecoder
import at.asitplus.signum.indispensable.SignumEncodingHelpers.decodeFrom
import at.asitplus.signum.indispensable.SignumEncodingHelpers.encodeTo
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.RsaPublicKey
import com.ionspin.kotlin.bignum.integer.Sign

/** Representation of the key in the format used by iOS. */
// TODO: this should probably be its own source format
val PublicKey.iosEncoded: ByteArray
    get() = when (this) {
        is EcdsaPublicKey -> {
            curve.requireBuiltIn()
            toAnsiX963Encoded(useCompressed = false)
        }
        else -> this.asn1.toRepresentation().subjectPublicKey.also {
            require(it.numPaddingBits == 0) { "SPKI is not full octets, cannot convert to iOS" }
        }.bitCarryingBytes
    }

/** Provider contract for converting [PublicKey]s to and from their X.509 `SubjectPublicKeyInfo` form. Both functions return `null` if the provider does not support the value. */
interface Asn1PublicKeyFormatProvider {
    /** Return the ASN.1 representation, or null if this provider does not support the value. */
    fun encodeToAsn1(value: PublicKey): SubjectPublicKeyInfo? = null

    fun decodeFromAsn1(publicKeyInfo: SubjectPublicKeyInfo): PublicKey?

    // TODO: this should be its own source format, with its own unknown wrapper, etc
    fun decodeFromDidKey(codec: UVarInt, keyBytes: ByteArray): PublicKey?
}

/** Decoders that construct an [RsaPublicKey] from its ASN.1 representations. */
object RsaPublicKeyAsn1Constructors
    : Asn1EncodingHelpers.Asn1Decoders.WithPEM<SubjectPublicKeyInfo, RsaPublicKey> by
    (asn1Decoders(SubjectPublicKeyInfo.Companion) { src: SubjectPublicKeyInfo ->
        val decoded = Pkcs1RsaPublicKeyInfo.of(src, Signum.Der)
        RsaPublicKeyAsn1Constructors.invoke(decoded)
    }.withAlternativePemDecoder { RsaPublicKeyAsn1Constructors.PKCS1 })
{
    val PKCS1 get() = asn1Decoders(Pkcs1RsaPublicKeyInfo.Companion) { src ->
        RsaPublicKey(
            n = src.modulus as Asn1Integer.Positive,
            e = src.publicExponent as Asn1Integer.Positive,
        )
    }

    operator fun invoke(src: Pkcs1RsaPublicKeyInfo) = PKCS1(src)
}

val RsaPublicKey.Companion.fromAsn1 get() = RsaPublicKeyAsn1Constructors

/** Encoders that convert an [RsaPublicKey] to its ASN.1 representations. */
class RsaPublicKeyAsn1Converters(self: RsaPublicKey) :
    Asn1EncodingHelpers.Asn1Encoders.WithPEM<SubjectPublicKeyInfo> by
    (self.asn1Encoders { SubjectPublicKeyInfo.from(convert(it), Signum.Der) })
{
    val pkcs1 = self.asn1Encoders(::convert)

    companion object {
        private fun convert(self: RsaPublicKey) = Pkcs1RsaPublicKeyInfo(self.n, self.e)
    }
}

val RsaPublicKey.asn1 get() = RsaPublicKeyAsn1Converters(this)

/** Encoders that convert an [EcdsaPublicKey] to its ASN.1 representations. */
class EcdsaPublicKeyAsn1Converters(self: EcdsaPublicKey) :
    Asn1EncodingHelpers.Asn1Encoders.WithPEM<SubjectPublicKeyInfo> by
    (self.asn1Encoders { spki(self) })
{

    val toSec1 = { self.encodeTo(::convert) }

    companion object {
        /**
         * Built-in curves are encoded directly, so this works before any provider is installed (the built-in
         * [Asn1PublicKeyFormatProvider] relies on this path). Other curves are dispatched to the installed providers,
         * exactly as `PublicKey.asn1` does.
         */
        private fun spki(self: EcdsaPublicKey): SubjectPublicKeyInfo =
            if (self.curve.isBuiltIn) SubjectPublicKeyInfo.from(convert(self))
            else (self as PublicKey).asn1.toRepresentation()

        private fun convert(self: EcdsaPublicKey): Sec1EcPublicKeyInfo {
            self.curve.requireBuiltIn()
            return when (self.preferCompressedRepresentation) {
                true -> Sec1EcPublicKeyInfo.Compressed(self.curve.oid, self.xBytes, self.yCompressed == Sign.POSITIVE)
                false -> Sec1EcPublicKeyInfo.Uncompressed(self.curve.oid, self.xBytes, self.yBytes)
            }
        }
    }
}

val EcdsaPublicKey.asn1 get() = EcdsaPublicKeyAsn1Converters(this)

/** Decoders that construct an [EcdsaPublicKey] from its ASN.1 representations. */
@OptIn(SignumInternals::class)
object EcdsaPublicKeyAsn1Constructors :
    Asn1EncodingHelpers.Asn1Decoders.WithPEM<SubjectPublicKeyInfo, EcdsaPublicKey> by
    (asn1Decoders(SubjectPublicKeyInfo.Companion) { src: SubjectPublicKeyInfo ->
        // Built-in curves are decoded directly (also before any provider is installed); all other SPKIs are
        // dispatched to the installed providers, exactly as `PublicKey.fromAsn1` does.
        val sec1 = runCatchingNonFatal { Sec1EcPublicKeyInfo.of(src, Signum.Der) }.getOrNull()
        if (sec1 != null && BuiltInECCurve.entries.any { it.oid == sec1.curveOid })
            EcdsaPublicKey.fromAsn1.SEC1(sec1)
        else when (val decoded = PublicKey.fromAsn1(src)) {
            is EcdsaPublicKey -> decoded
            is ServiceLoader.UnknownShim -> throw decoded.lookupResult
            else -> throw UnsupportedCryptoException(
                "Expected an EC public key, but the SubjectPublicKeyInfo decodes to ${decoded::class.simpleName}")
        }
    })
{
    val SEC1 get() = decodeFrom { parsed: Sec1EcPublicKeyInfo -> runRethrowing {
        val curve = BuiltInECCurve.entries.find { it.oid == parsed.curveOid }
            ?: throw UnsupportedCryptoException("Unsupported EC curve ${parsed.curveOid}")
        val key = when (parsed) {
            is Sec1EcPublicKeyInfo.Compressed -> EcdsaPublicKey.fromCompressed(curve, parsed.x, parsed.positiveY)
            is Sec1EcPublicKeyInfo.Uncompressed -> EcdsaPublicKey.fromUncompressed(curve, parsed.x, parsed.y)
        }
        EcdsaPublicKey(key.publicPoint, key.preferCompressedRepresentation)
    } }

    operator fun invoke(sec1: Sec1EcPublicKeyInfo) = SEC1(sec1)
}

val EcdsaPublicKey.Companion.fromAsn1 get() = EcdsaPublicKeyAsn1Constructors
