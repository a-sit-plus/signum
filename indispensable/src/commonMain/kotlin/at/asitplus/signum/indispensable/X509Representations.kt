@file:OptIn(SignumInternals::class)

package at.asitplus.signum.indispensable

import at.asitplus.signum.rethrowingAs
import at.asitplus.nonFatalOrThrow
import at.asitplus.awesn1.*
import at.asitplus.awesn1.crypto.*
import at.asitplus.awesn1.crypto.pki.*
import at.asitplus.awesn1.io.decodeFromSource
import at.asitplus.awesn1.io.encodeToSink
import at.asitplus.awesn1.serialization.*
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.Asn1EncodingHelpers.asn1Decoders
import at.asitplus.signum.indispensable.Asn1EncodingHelpers.asn1DecodersWith
import at.asitplus.signum.indispensable.Asn1EncodingHelpers.asn1Encoders
import at.asitplus.signum.indispensable.Asn1EncodingHelpers.asn1EncodersWith
import at.asitplus.signum.indispensable.Asn1EncodingHelpers.withAlternativePemDecoder
import at.asitplus.signum.indispensable.SignumEncodingHelpers.decodeFrom
import at.asitplus.signum.indispensable.SignumEncodingHelpers.decodeWith
import at.asitplus.signum.indispensable.SignumEncodingHelpers.encodeTo
import at.asitplus.signum.indispensable.SignumEncodingHelpers.encodeWith
import at.asitplus.signum.indispensable.agree.KeyAgreementPublicValue
import at.asitplus.signum.indispensable.digest.Asn1DigestAlgorithmProvider
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.mac.Asn1MACAlgorithmProvider
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCode
import at.asitplus.signum.indispensable.pki.*
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.indispensable.sign.Asn1SignatureAlgorithmProvider
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import com.ionspin.kotlin.bignum.integer.BigInteger
import kotlinx.io.Sink
import kotlinx.io.Source
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.decodeFromHexString
import kotlinx.serialization.serializer
import kotlin.experimental.ExperimentalTypeInference

//// ==================================================================================
//// GENERIC CODE STARTS HERE; TOUCH *VERY* CAREFULLY (or not at all without asking me)
//// ==================================================================================

/**
 * The methods in this class are useful for extension authors that want their custom types
 * to convert from/to ASN.1 (via awesn1).
 * See the rest of this file for detailed usage examples, but very generally:
 * - `val YourType.asn1 get() = asn1Encoders { Asn1Type(...) }`
 *    gives you `asn1.toRepresentation()`, `asn1.toTlv()`, `asn1.toDer()`, etc.
 * - `val YourType.Companion.fromAsn1 get() = asn1Decoders { src: Asn1Type -> YourType(...) }`
 *    gives you `fromAsn1()` and all of its overloads (TLV, DER, etc.)
 *
 * Recommended usage is as `import ...Asn1EncodingHelpers.asn1Encoders` and
 * `import ...Asn1EncodingHelpers.asn1Decoders`.
 * Do **not** directly interface with the Impl classes.
 * Doing so is **unsupported** and will risk (among other things) breaking round trip re-encoding.
 */
object Asn1EncodingHelpers {
/** Usage:
 * - to ASN.1 type: `.asn1.toRepresentation()`
 * - to ASN.1 TLV: `asn1.toTlv()`
 * - to ASN.1 DER: `asn1.toDer()`
 */
interface Asn1Encoders<out Asn1Type: Any> {
    /** Converts the type to its ASN.1 representation. */
    fun toRepresentation(): Asn1Type
    /** Converts the type to ASN.1 TLV. */
    fun toTlv(): Asn1Element
    /** Converts the type to ASN.1 DER bytes. */
    fun toDer(): ByteArray
    /** Converts the type to ASN.1 DER and writes to the sink. */
    fun toDer(sink: Sink)

    /** Usage:
     * - to ASN.1 type: `.asn1.toRepresentation()`
     * - to ASN.1 TLV: `.asn1.toTlv()`
     * - to ASN.1 DER: `.asn1.toDer()`
     * - to ASN.1 PEM: `asn1.toPem()`
     */
    interface WithPEM<out Asn1Type: WithPemLabel> : Asn1Encoders<Asn1Type> {
        fun toPem(): String
    }
}

/**
 * The ASN.1 conversion boundary: an [Asn1Exception] and an [UnsupportedCryptoException] pass unchanged, fatal errors
 * propagate, and every other failure becomes an [Asn1Exception] with the original as its cause.
 */
@OptIn(SignumInternals::class)
internal inline fun <R> asn1Boundary(block: () -> R): R =
    rethrowingAs<Asn1Exception, R>({ Asn1Exception(it.message, it) }, block)

open class Asn1EncodersImpl<Asn1Type: Any> @SignumInternals constructor (
    private val convertingBuilder: ()->Asn1Type,
    protected val serializer: KSerializer<Asn1Type>,
) : Asn1Encoders<Asn1Type> {
    override fun toRepresentation(): Asn1Type = asn1Boundary { convertingBuilder() }
    override fun toTlv(): Asn1Element = Signum.Der.encodeToTlv(serializer, toRepresentation())
    override fun toDer(): ByteArray = Signum.Der.encodeToByteArray(serializer, toRepresentation())
    override fun toDer(sink: Sink) = Signum.Der.encodeToSink(serializer, toRepresentation(), sink)
    class WithPEM<Asn1Type: WithPemLabel> @SignumInternals constructor(
        convertingBuilder: ()->Asn1Type,
        serializer: KSerializer<Asn1Type>
    ): Asn1EncodersImpl<Asn1Type>(convertingBuilder, serializer), Asn1Encoders.WithPEM<Asn1Type> {
        override fun toPem(): String = toRepresentation().encodeToPem(serializer, Signum.Der)
    }
}

@OptIn(ExperimentalTypeInference::class)
@OverloadResolutionByLambdaReturnType
inline fun <
    reified Asn1Type: Any,
    reified AbstractType: WithSourceRepresentation
> AbstractType.asn1Encoders(
    crossinline fn: (AbstractType)->Asn1Type
): Asn1Encoders<Asn1Type> =
    Asn1EncodersImpl(
        convertingBuilder = { this@asn1Encoders.encodeTo(fn) },
        serializer = Signum.Der.serializersModule.serializer<Asn1Type>())

@OptIn(ExperimentalTypeInference::class)
@OverloadResolutionByLambdaReturnType
inline fun <
    reified Asn1Type: WithPemLabel,
    reified AbstractType: WithSourceRepresentation
> AbstractType.asn1Encoders(
    crossinline fn: (AbstractType)->Asn1Type
): Asn1Encoders.WithPEM<Asn1Type> =
    Asn1EncodersImpl.WithPEM(
        convertingBuilder = { this@asn1Encoders.encodeTo(fn) },
        serializer = Signum.Der.serializersModule.serializer<Asn1Type>(),
    )

@OptIn(ExperimentalTypeInference::class)
@OverloadResolutionByLambdaReturnType
inline fun<
    reified ProviderType: Any,
    reified Asn1Type: Any,
    reified AbstractType: WithSourceRepresentation
> AbstractType.asn1EncodersWith(
    crossinline fn: ProviderType.(AbstractType)->Asn1Type?
): Asn1Encoders<Asn1Type> =
    Asn1EncodersImpl(
        convertingBuilder = { this@asn1EncodersWith.encodeWith(fn) },
        serializer = Signum.Der.serializersModule.serializer<Asn1Type>(),
    )

@OptIn(ExperimentalTypeInference::class)
@OverloadResolutionByLambdaReturnType
inline fun<
    reified ProviderType: Any,
    reified Asn1Type: WithPemLabel,
    reified AbstractType: WithSourceRepresentation
> AbstractType.asn1EncodersWith(
    crossinline fn: ProviderType.(AbstractType)->Asn1Type?
): Asn1Encoders.WithPEM<Asn1Type> =
    Asn1EncodersImpl.WithPEM(
        convertingBuilder = { this@asn1EncodersWith.encodeWith(fn) },
        serializer = Signum.Der.serializersModule.serializer<Asn1Type>(),
    )

/** Usage:
 * - from ASN.1 type: `fromAsn1(asn1Representation)`
 * - from ASN.1 TLV: `fromAsn1(asn1Element)`
 * - from ASN.1 DER (bytes): `fromAsn1(derEncoded)`
 * - from ASN.1 DER (hex): `fromAsn1.fromHexString(derHexBytes)`
 */
interface Asn1Decoders<in Asn1Type: Any, out AbstractType: WithSourceRepresentation>
{
    /** Parses the type from the [asn1Representation]. */
    operator fun invoke(asn1Representation: Asn1Type): AbstractType
    /** Parses the type from the TLV [Asn1Element] */
    operator fun invoke(asn1Element: Asn1Element): AbstractType
    /** Parses the type from its DER encoding */
    operator fun invoke(derBytes: ByteArray): AbstractType
    /** Parses the type from a [Source] providing its DER encoding */
    operator fun invoke(derSource: Source, limit: Long = Signum.Der.configuration.maxInputLength): AbstractType
    /** Parses the type from its hex-encoded DER encoding. */
    fun fromHexString(derHexBytes: String): AbstractType

    /** Usage:
     * - from ASN.1 type: `fromAsn1(asn1Representation)`
     * - from ASN.1 TLV: `fromAsn1(asn1Element)`
     * - from ASN.1 DER (bytes): `fromAsn1(derEncoded)`
     * - from ASN.1 DER (hex): `fromAsn1.fromHexString(derHexBytes)`
     * - from ASN.1 PEM (single): `fromAsn1(pemEncoded)`
     * - from ASN.1 PEM (multiple): `fromAsn1.list(pemEncoded)`
     */
    interface WithPEM<in Asn1Type: Any, out AbstractType: WithSourceRepresentation>
        : Asn1Decoders<Asn1Type, AbstractType> {
        /** Parses the type from its PEM encoding. */
        operator fun invoke(pemEncoded: String): AbstractType
        /** Parses multiple instances of the type from their PEM encoding. */
        fun list(pemEncoded: String): Iterable<AbstractType>
        /** Whether a PEM block labelled [pemLabel] is one this decoder reads. */
        fun acceptsPemLabel(pemLabel: String): Boolean
    }
}

open class Asn1DecodersImpl<Asn1Type : Any, AbstractType : WithSourceRepresentation> @SignumInternals constructor (
    private val convertingBuilder: (Asn1Type)->AbstractType,
    protected val serializer: KSerializer<Asn1Type>
) : Asn1Decoders<Asn1Type, AbstractType> {

    override operator fun invoke(asn1Representation: Asn1Type): AbstractType =
        asn1Boundary { convertingBuilder(asn1Representation) }

    override operator fun invoke(asn1Element: Asn1Element): AbstractType =
        invoke(Signum.Der.decodeFromTlv(serializer, asn1Element))

    override operator fun invoke(derBytes: ByteArray): AbstractType =
        invoke(Signum.Der.decodeFromByteArray(serializer, derBytes))

    override operator fun invoke(derSource: Source, limit: Long): AbstractType =
        invoke(Signum.Der.decodeFromSource(serializer, derSource, limit))

    /** Parses the type from its hex-encoded DER encoding. */
    override fun fromHexString(derHexBytes: String): AbstractType =
        invoke(Signum.Der.decodeFromHexString(serializer, derHexBytes))

    class WithPEM<Asn1Type : WithPemLabel, AbstractType: WithSourceRepresentation> @SignumInternals constructor(
        convertingBuilder: (Asn1Type)->AbstractType,
        serializer: KSerializer<Asn1Type>,
        private val pemSpec: PemDeserializable<Asn1Type>
    ) :
        Asn1DecodersImpl<Asn1Type, AbstractType>(convertingBuilder, serializer),
        Asn1Decoders.WithPEM<Asn1Type, AbstractType>
    {
        override operator fun invoke(pemEncoded: String): AbstractType =
            invoke(pemSpec.decodeFromPem(serializer, pemEncoded, Signum.Der))

        override fun list(pemEncoded: String): Iterable<AbstractType> =
            pemSpec.decodeAllFromPem(serializer, pemEncoded, Signum.Der).map(::invoke)

        override fun acceptsPemLabel(pemLabel: String): Boolean =
            pemLabel == pemSpec.canonicalPemLabel || pemLabel in pemSpec.alternativePemLabels
    }
}

inline fun <reified Asn1Type: Any, reified AbstractType: WithSourceRepresentation> asn1Decoders(
    crossinline fn: (Asn1Type)->AbstractType
): Asn1Decoders<Asn1Type, AbstractType> =
    Asn1DecodersImpl(
        decodeFrom(fn),
        Signum.Der.serializersModule.serializer<Asn1Type>())

inline fun <reified Asn1Type: WithPemLabel, reified AbstractType: WithSourceRepresentation> asn1Decoders(
    companion: PemDeserializable<Asn1Type>,
    crossinline fn: (Asn1Type)->AbstractType
): Asn1Decoders.WithPEM<Asn1Type, AbstractType> =
    Asn1DecodersImpl.WithPEM(
        decodeFrom(fn),
        Signum.Der.serializersModule.serializer<Asn1Type>(),
        companion
    )

inline fun <
    reified OriginalAsn1Type : WithPemLabel,
    reified AlternateAsn1Type : WithPemLabel,
    reified AbstractType : WithSourceRepresentation
> Asn1Decoders.WithPEM<OriginalAsn1Type, AbstractType>.withAlternativePemDecoder(
    alternateDecoder: Asn1Decoders.WithPEM<AlternateAsn1Type, AbstractType>
) = withAlternativePemDecoder { alternateDecoder }

inline fun <
    reified OriginalAsn1Type : WithPemLabel,
    reified AlternateAsn1Type : WithPemLabel,
    reified AbstractType : WithSourceRepresentation
> Asn1Decoders.WithPEM<OriginalAsn1Type, AbstractType>.withAlternativePemDecoder(
    crossinline alternateDecoder: ()->Asn1Decoders.WithPEM<AlternateAsn1Type, AbstractType>
) = object : Asn1Decoders.WithPEM<OriginalAsn1Type, AbstractType> by this {
    // Dispatches on the PEM label, not on the text of a failure.
    override fun invoke(pemEncoded: String): AbstractType {
        val alternate = alternateDecoder()
        val label = PemBlock.decodeFromPem(pemEncoded).pemLabel
        return if (alternate.acceptsPemLabel(label)) alternate(pemEncoded) else this@withAlternativePemDecoder(pemEncoded)
    }

    override fun acceptsPemLabel(pemLabel: String): Boolean =
        alternateDecoder().acceptsPemLabel(pemLabel) || this@withAlternativePemDecoder.acceptsPemLabel(pemLabel)

    override fun list(pemEncoded: String): Iterable<AbstractType> =
        PemBlock.decodeAllFromPem(pemEncoded).map {
            invoke(it.encodeToPem())
        }
}

@Suppress("BOUNDS_NOT_ALLOWED_IF_BOUNDED_BY_TYPE_PARAMETER")
/** Provider + no PEM + unknown doesn't want source */
inline fun <
    reified ProviderType: Any,
    reified Asn1Type: Any,
    reified AbstractType: WithSourceRepresentation,
    UnknownType
> asn1DecodersWith(
    crossinline fn: ProviderType.(Asn1Type)->AbstractType?,
    crossinline unknownCtor: (() -> UnsupportedCryptoException)->UnknownType
) : Asn1Decoders<Asn1Type, AbstractType> where UnknownType : AbstractType, UnknownType : ServiceLoader.UnknownShim =
    Asn1DecodersImpl(
        decodeWith(fn, unknownCtor),
        Signum.Der.serializersModule.serializer<Asn1Type>(),
    )

@Suppress("BOUNDS_NOT_ALLOWED_IF_BOUNDED_BY_TYPE_PARAMETER")
/** Provider + no PEM + unknown wants source */
inline fun <
    reified ProviderType: Any,
    reified Asn1Type: Any,
    reified AbstractType: WithSourceRepresentation,
    UnknownType
> asn1DecodersWith(
    crossinline fn: ProviderType.(Asn1Type)->AbstractType?,
    crossinline unknownCtor: (Asn1Type, () -> UnsupportedCryptoException)->UnknownType
) : Asn1Decoders<Asn1Type, AbstractType> where UnknownType : AbstractType, UnknownType : ServiceLoader.UnknownShim =
    Asn1DecodersImpl(
        decodeWith(fn, unknownCtor),
        Signum.Der.serializersModule.serializer<Asn1Type>(),
    )

@Suppress("BOUNDS_NOT_ALLOWED_IF_BOUNDED_BY_TYPE_PARAMETER")
/** Provider + PEM + unknown doesn't want source */
inline fun <
    reified ProviderType: Any,
    reified Asn1Type: WithPemLabel,
    reified AbstractType: WithSourceRepresentation,
    UnknownType
> asn1DecodersWith(
    companion: PemDeserializable<Asn1Type>,
    crossinline fn: ProviderType.(Asn1Type)->AbstractType?,
    crossinline unknownCtor: (() -> UnsupportedCryptoException)->UnknownType
) : Asn1Decoders.WithPEM<Asn1Type, AbstractType> where UnknownType : AbstractType, UnknownType : ServiceLoader.UnknownShim =
    Asn1DecodersImpl.WithPEM(
        decodeWith(fn, unknownCtor),
        Signum.Der.serializersModule.serializer<Asn1Type>(),
        companion
    )

@Suppress("BOUNDS_NOT_ALLOWED_IF_BOUNDED_BY_TYPE_PARAMETER")
/** Provider + PEM + unknown wants source */
inline fun <
    reified ProviderType: Any,
    reified Asn1Type: WithPemLabel,
    reified AbstractType: WithSourceRepresentation,
    UnknownType
> asn1DecodersWith(
    companion: PemDeserializable<Asn1Type>,
    crossinline fn: ProviderType.(Asn1Type)->AbstractType?,
    crossinline unknownCtor: (Asn1Type, () -> UnsupportedCryptoException)->UnknownType
) : Asn1Decoders.WithPEM<Asn1Type, AbstractType> where UnknownType : AbstractType, UnknownType : ServiceLoader.UnknownShim =
    Asn1DecodersImpl.WithPEM(
        decodeWith(fn, unknownCtor),
        Signum.Der.serializersModule.serializer<Asn1Type>(),
        companion
    )

}

//// ==========================================
//// GENERIC CODE DONE; actual extensions below
//// ==========================================

val SignatureAlgorithm.asn1 get() =
    asn1EncodersWith(Asn1SignatureAlgorithmProvider::encodeToAsn1)

val SignatureAlgorithm.Companion.fromAsn1 get() =
    asn1DecodersWith(Asn1SignatureAlgorithmProvider::decodeFromAsn1, SignatureAlgorithm::Unknown)

val Digest.asn1 get() =
    asn1EncodersWith(Asn1DigestAlgorithmProvider::encodeToAsn1)

val Digest.Companion.fromAsn1 get() =
    asn1DecodersWith(Asn1DigestAlgorithmProvider::decodeFromAsn1, Digest::Unknown)

val MessageAuthenticationCode.asn1 get() =
    asn1EncodersWith(Asn1MACAlgorithmProvider::encodeToAsn1)

val MessageAuthenticationCode.Companion.fromAsn1 get() =
    asn1DecodersWith(Asn1MACAlgorithmProvider::decodeFromAsn1, MessageAuthenticationCode::Unknown)

val PublicKey.asn1 get() =
    asn1EncodersWith(Asn1PublicKeyFormatProvider::encodeToAsn1)

val PublicKey.Companion.fromAsn1 get() =
    asn1DecodersWith(SubjectPublicKeyInfo.Companion, Asn1PublicKeyFormatProvider::decodeFromAsn1, PublicKey::Unknown)
        .withAlternativePemDecoder(RsaPublicKey.fromAsn1.PKCS1)

val KeyAgreementPublicValue.asn1 get() =
    (this as? PublicKey)?.asn1
        ?: (this as? KeyAgreementPublicValue.ECDH)?.asPublicKey()?.asn1
        ?: throw UnsupportedCryptoException("Key agreement public value cannot be encoded as an ASN.1 public key: ${this::class.simpleName}")

val KeyAgreementPublicValue.Companion.fromAsn1 get() =
    asn1Decoders(SubjectPublicKeyInfo) {
        val publicKey = PublicKey.fromAsn1(it)
        publicKey as? KeyAgreementPublicValue
            ?: throw UnsupportedCryptoException("Decoded public key does not support key agreement: ${publicKey::class.simpleName}")
    }

/** The PKCS#8 encoding of this key. It contains the private key. */
@SecretExposure
val PrivateKey.asn1 get() =
    asn1EncodersWith(Asn1PrivateKeyFormatProvider::encodeToAsn1)

/** Decodes PKCS#8 or a legacy RSA or EC PEM. Unsupported PKCS#8 keys retain their original encoding. */
val PrivateKey.Companion.fromAsn1: Asn1EncodingHelpers.Asn1Decoders.WithPEM<Pkcs8PrivateKeyInfo, PrivateKey>
    get() = PrivateKeyAsn1Decoder

private object PrivateKeyAsn1Decoder : Asn1EncodingHelpers.Asn1Decoders.WithPEM<Pkcs8PrivateKeyInfo, PrivateKey> {
    private val fromModel = decodeWith(Asn1PrivateKeyFormatProvider::decodeFromAsn1, PrivateKey::Unknown)
    private val decoder = Asn1EncodingHelpers.Asn1DecodersImpl(fromModel, Pkcs8PrivateKeyInfo.serializer())

    override fun invoke(asn1Representation: Pkcs8PrivateKeyInfo) = fromModel(asn1Representation)
    override fun invoke(asn1Element: Asn1Element) = redactDecode { decoder(asn1Element) }
    override fun invoke(derBytes: ByteArray) = redactDecode { decoder(derBytes) }
    override fun invoke(derSource: Source, limit: Long) = redactDecode { decoder(derSource, limit) }
    override fun fromHexString(derHexBytes: String) = redactDecode { decoder.fromHexString(derHexBytes) }

    override fun invoke(pemEncoded: String): PrivateKey {
        val blocks = readPem(pemEncoded)
        require(blocks.size == 1) { "Multiple PEM blocks found in string" }
        return decodePem(blocks.single())
    }

    override fun list(pemEncoded: String): Iterable<PrivateKey> =
        readPem(pemEncoded).map(::decodePem)

    override fun acceptsPemLabel(pemLabel: String): Boolean = pemLabel in setOf(
        Pkcs8PrivateKeyInfo.PEM_LABEL_PRIVATE_KEY,
        Pkcs8PrivateKeyInfo.PEM_LABEL_RSA_PRIVATE_KEY,
        Pkcs8PrivateKeyInfo.PEM_LABEL_EC_PRIVATE_KEY,
    )

    private fun readPem(pemEncoded: String): List<PemBlock> =
        redactProviderFailure("Malformed private key PEM") { PemBlock.decodeAllFromPem(pemEncoded) }

    private fun decodePem(block: PemBlock): PrivateKey {
        if (block.headers.any()) throw Asn1Exception("Expected empty PEM headers")
        return when (block.pemLabel) {
            Pkcs8PrivateKeyInfo.PEM_LABEL_PRIVATE_KEY -> invoke(block.payload)
            Pkcs8PrivateKeyInfo.PEM_LABEL_RSA_PRIVATE_KEY ->
                redactDecode { RsaPrivateKey.fromAsn1.PKCS1(block.payload) }
            Pkcs8PrivateKeyInfo.PEM_LABEL_EC_PRIVATE_KEY ->
                redactDecode { EcdsaPrivateKey.fromAsn1.SEC1(block.payload) }
            else -> throw IllegalArgumentException("Unexpected PEM label for a private key")
        }
    }

    private inline fun <T> redactDecode(decode: () -> T): T = try {
        decode()
    } catch (failure: Throwable) {
        val message = "Malformed private key encoding"
        throw when (failure.nonFatalOrThrow()) {
            is SerializationException -> SerializationException(message)
            is Asn1Exception -> Asn1Exception(message)
            else -> IllegalArgumentException(message)
        }
    }
}

private class X509UnparsedSignature : AbstractSignature {
    override val sourceRepresentation = SourceRepresentationStorage()
    override fun withSignatureAlgorithm(signatureAlgorithm: SignatureAlgorithm) =
        parseWithSignatureAlgorithm(this, signatureAlgorithm)

    override fun toString() = "Unparsed Signature (from X.509: $sourceRepresentation)"
}

val AbstractSignature.Companion.fromAsn1 get() =
    asn1Decoders<X509SignatureValue, AbstractSignature> { X509UnparsedSignature() }

val AbstractSignature.asn1 get() =
    when (this) {
        is Signature -> this@asn1.asn1
        else -> asn1Encoders<X509SignatureValue, _> { throw UnsupportedOperationException("Unparsed signature in format ${this.sourceFormat} cannot be converted to ASN.1") }
    }

val Signature.Companion.fromAsn1 get() =
    AbstractSignature.fromAsn1

val Signature.asn1 get() =
    asn1EncodersWith(SignatureFormatProvider::encodeToAsn1)

val TbsCertificate.asn1 get() = asn1Encoders<X509TbsCertificate,_> {
    X509TbsCertificate(
        serialNumber = serialNumber.toAsn1Integer(),
        signatureAlgorithm = signatureAlgorithm.asn1.toRepresentation(),
        issuerName = issuerName.asn1.toRepresentation(),
        validFrom = Asn1Time.SecondsCapped(validFrom),
        validUntil = Asn1Time.SecondsCapped(validUntil),
        subjectName = subjectName.asn1.toRepresentation(),
        subjectPublicKeyInfo = publicKey.asn1.toRepresentation(),
        issuerUniqueID = issuerUniqueID?.let { Asn1BitString(it) },
        subjectUniqueID = subjectUniqueID?.let { Asn1BitString(it) },
        extensions = extensions.map { it.asn1.toRepresentation() }
    )
}

/**
 * The longest INTEGER, in octets, that certificate decoding converts where RFC 5280 uses one to identify or count
 * something: the serial number, and in extensions the authority's certificate serial number, `BaseDistance` and notice
 * numbers. Longer ones fail to decode, an extension falls back to unknown.
 */
@SignumInternals
const val MAX_DECODED_SERIAL_OCTETS: Int = 128

val TbsCertificate.Companion.fromAsn1 get() = asn1Decoders<X509TbsCertificate,_> { src ->
    TbsCertificate(
        // RFC 5280 Section 4.1.2.2 caps serial numbers at 20 octets, but real certificates exceed that, so decoding is
        // lenient. It still rejects absurd lengths before the bignum conversion.
        serialNumber = src.serialNumber.toBigInteger(MAX_DECODED_SERIAL_OCTETS),
        signatureAlgorithm = SignatureAlgorithm.fromAsn1(src.signatureAlgorithm),
        issuerName = Name.fromAsn1(src.issuerName),
        validFrom = src.validity.validFrom.instant,
        validUntil = src.validity.validUntil.instant,
        subjectName = Name.fromAsn1(src.subjectName),
        publicKey = PublicKey.fromAsn1(src.subjectPublicKeyInfo),
        issuerUniqueID = src.issuerUniqueID?.bitCarryingBytes,
        subjectUniqueID = src.subjectUniqueID?.bitCarryingBytes,
        extensions = src.extensions?.map { CertificateExtension.fromAsn1(it) }.orEmpty(),
        strict = false, // Received serial numbers need not meet the constraints imposed on new certificates.
    )
}

val CertificateExtension.asn1 get() =
    asn1EncodersWith<CertificateExtensionProvider, X509CertificateExtension, CertificateExtension> { extension ->
        encodeToAsn1(extension)?.also { encoded ->
            if (encoded.oid != extension.oid || encoded.critical != extension.critical) throw IllegalStateException(
                "The provider encoded ${extension.oid} (critical=${extension.critical}) as ${encoded.oid} " +
                    "(critical=${encoded.critical})"
            )
        }
    }

val CertificateExtension.Companion.fromAsn1 get() =
    asn1DecodersWith<CertificateExtensionProvider, X509CertificateExtension, CertificateExtension, CertificateExtension.Unknown>(
        { wire ->
            decodeFromAsn1(wire)?.also { decoded ->
                // A provider's result must carry the wire's oid and critical; see CertificateExtensionProvider.
                if (decoded.oid != wire.oid || decoded.critical != wire.critical) throw IllegalStateException(
                    "The provider decoded ${wire.oid} (critical=${wire.critical}) as ${decoded.oid} " +
                        "(critical=${decoded.critical})"
                )
            }
        },
        CertificateExtension::Unknown,
    )

val Certificate.asn1 get() =
    asn1Encoders<X509Certificate, _> { src ->
        X509Certificate(
            tbsCertificate = src.tbsCertificate.asn1.toRepresentation(),
            signatureAlgorithm = src.tbsCertificate.signatureAlgorithm.asn1.toRepresentation(),
            signatureValue = src.signatureValue.asn1.toRepresentation(),
        )
    }

val Certificate.Companion.fromAsn1 get() =
    asn1Decoders(X509Certificate.Companion) { src ->
        val tbsCertificate = TbsCertificate.fromAsn1(src.tbsCertificate)
        require(SignatureAlgorithm.fromAsn1(src.signatureAlgorithm) == tbsCertificate.signatureAlgorithm) {
            "Inner TBS certificate signature algorithm ${src.tbsCertificate.signatureAlgorithm} != certificate outer " +
                    "signature algorithm ${src.signatureAlgorithm}, that earns the whole certificate with serial " +
                    "${src.tbsCertificate.serialNumber} a spot on my naughty list!"
        }
        Certificate(
            tbsCertificate = tbsCertificate,
            signatureValue = Signature.fromAsn1(src.signatureValue))
    }

val GeneralName.asn1 get() =
    asn1EncodersWith(GeneralNameFormatProvider::encodeToAsn1)

val GeneralName.Companion.fromAsn1 get() =
    asn1Decoders<X509GeneralName, GeneralName>(::decodeAsn1GeneralName)

val GeneralName.asn1TagValue: ULong get() = this@asn1TagValue.asn1.toRepresentation().tag.tagValue

val AlternativeNames.asn1 get() =
    asn1Encoders<X509GeneralNames,_> {
        X509GeneralNames(generalNames.map { it.asn1.toRepresentation() })
    }

val AlternativeNames.Companion.fromAsn1 get() =
    asn1Decoders<X509GeneralNames,_> { src ->
        AlternativeNames(src.entries.map { GeneralName.fromAsn1(it) })
    }

val RelativeDistinguishedName.asn1 get() =
    asn1Encoders<X500RelativeDistinguishedName, _> { src ->
        X500RelativeDistinguishedName(src.attrsAndValues.map {
            it.asn1.toRepresentation()
        }.toSet())
    }

val RelativeDistinguishedName.Companion.fromAsn1 get() =
    asn1Decoders<X500RelativeDistinguishedName, _> { src ->
        RelativeDistinguishedName.ofDistinctTypes(src.attrsAndValues.map { AttributeTypeAndValue.fromAsn1(it) })
    }

val AttributeTypeAndValue.asn1 get() = asn1EncodersWith(AttributeTypeAndValueAsn1Provider::encodeToAsn1)

val AttributeTypeAndValue.Companion.fromAsn1: Asn1EncodingHelpers.Asn1Decoders<X500AttributeTypeAndValue, AttributeTypeAndValue>
    get() = Asn1EncodingHelpers.Asn1DecodersImpl(
        ::decodeAsn1Attribute,
        X500AttributeTypeAndValue.serializer(),
    )

val Name.asn1 get() =
    asn1Encoders<X500Name, _> { src ->
        X500Name(src.relativeDistinguishedNames.map { it.asn1.toRepresentation() })
    }

val Name.Companion.fromAsn1 get() =
    asn1Decoders<X500Name, _> { src ->
        Name(src.map {
            RelativeDistinguishedName.fromAsn1(it)
        })
    }

val CsrAttribute.asn1 get() = asn1EncodersWith(CsrAttributeAsn1Provider::encodeToAsn1)

val CsrAttribute.Companion.fromAsn1 get() =
    asn1DecodersWith(CsrAttributeAsn1Provider::decodeFromAsn1, CsrAttribute::Unknown)

val TbsCertificationRequest.asn1 get() =
    asn1Encoders<Pkcs10CertificationRequestInfo, _> { src ->
        Pkcs10CertificationRequestInfo(
            subjectName = src.subjectName.asn1.toRepresentation(),
            publicKey = src.publicKey.asn1.toRepresentation(),
            attributes = src.attributes.map { it.asn1.toRepresentation() }.toSet(),
        )
    }

val TbsCertificationRequest.Companion.fromAsn1 get() =
    asn1Decoders<Pkcs10CertificationRequestInfo, _> { src ->
        TbsCertificationRequest(
            subjectName = Name.fromAsn1(src.subjectName),
            publicKey = PublicKey.fromAsn1(src.publicKey),
            attributes = src.attributes.map { CsrAttribute.fromAsn1(it) },
        )
    }

val CertificationRequest.asn1 get() =
    asn1Encoders<Pkcs10CertificationRequest, _> { src ->
        Pkcs10CertificationRequest(
            certificationRequestInfo = src.tbsCsr.asn1.toRepresentation(),
            signatureAlgorithm = src.signatureAlgorithm.asn1.toRepresentation(),
            signatureValue = src.signatureValue.asn1.toRepresentation(),
        )
    }

val CertificationRequest.Companion.fromAsn1 get() =
    asn1Decoders(Pkcs10CertificationRequest.Companion) { src ->
        CertificationRequest(
            tbsCsr = TbsCertificationRequest.fromAsn1(src.certificationRequestInfo),
            signatureAlgorithm = SignatureAlgorithm.fromAsn1(src.signatureAlgorithm),
            signatureValue = Signature.fromAsn1(src.signatureValue),
        )
    }
