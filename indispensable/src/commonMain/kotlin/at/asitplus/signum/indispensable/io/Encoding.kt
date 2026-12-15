package at.asitplus.signum.indispensable.io

import at.asitplus.signum.rethrowingAs
import at.asitplus.signum.SignumInternals
import at.asitplus.awesn1.BERTags
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.iosEncoded
import at.asitplus.signum.indispensable.misc.ANSIECPrefix
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.RsaPublicKey
import io.matthewnelson.encoding.base64.Base64
import io.matthewnelson.encoding.base64.Base64ConfigBuilder
import io.matthewnelson.encoding.core.Decoder.Companion.decodeToByteArray
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/** Strict Base64 URL encode */
val Base64UrlStrict = Base64(config = Base64ConfigBuilder().apply {
    lineBreakInterval = 0
    encodeToUrlSafe = true
    isLenient = false
    padEncoded = false
}.build())

/** Strict Base64 encoder */
val Base64Strict = Base64(config = Base64ConfigBuilder().apply {
    lineBreakInterval = 0
    encodeToUrlSafe = false
    isLenient = false
    padEncoded = true
}.build())

sealed class TemplateSerializer<T>(serialName: String = "") : KSerializer<T> {
    protected val realSerialName =
        serialName.ifEmpty { this::class.simpleName
            ?: throw IllegalArgumentException("Anonymous classes must specify a serialName explicitly") }
}

open class TransformingSerializerTemplate<ValueT, EncodedT>
    (private val parent: KSerializer<EncodedT>, private val encodeAs: (ValueT)->EncodedT,
     private val decodeAs: (EncodedT)->ValueT, serialName: String = "")
    : TemplateSerializer<ValueT>(serialName) {

    override val descriptor: SerialDescriptor =
        when (val kind = parent.descriptor.kind) {
            is PrimitiveKind -> PrimitiveSerialDescriptor(realSerialName, kind)
            else -> SerialDescriptor(realSerialName, parent.descriptor)
        }

    @OptIn(SignumInternals::class)
    override fun serialize(encoder: Encoder, value: ValueT) =
        rethrowingAs<SerializationException, Unit>({ SerializationException("Encoding failed: ${it.message}", it) }) {
            encoder.encodeSerializableValue(parent, encodeAs(value))
        }

    @OptIn(SignumInternals::class)
    override fun deserialize(decoder: Decoder): ValueT =
        rethrowingAs<SerializationException, ValueT>({ SerializationException("Decoding failed: ${it.message}", it) }) {
            decodeAs(decoder.decodeSerializableValue(parent))
        }
}

/** De-/serializes Base64 strings to/from [ByteArray] */
object ByteArrayBase64Serializer : TransformingSerializerTemplate<ByteArray, String>(
    parent = String.serializer(),
    encodeAs = { it.encodeToString(Base64Strict) },
    decodeAs = { it.decodeToByteArray(Base64Strict) }
)

/** De-/serializes Base64Url strings to/from [ByteArray] */
object ByteArrayBase64UrlSerializer : TransformingSerializerTemplate<ByteArray, String>(
    parent = String.serializer(),
    encodeAs = { it.encodeToString(Base64UrlStrict) },
    decodeAs = { it.decodeToByteArray(Base64UrlStrict) }
)

/** De-/serializes Base64Url strings to/from [ByteArray] rejecting padded strings for protocols that require unpadded Base64Url such as RFC7515 */
object ByteArrayBase64UrlNoPaddingSerializer : TransformingSerializerTemplate<ByteArray, String>(
    parent = String.serializer(),
    encodeAs = { it.encodeToString(Base64UrlStrict) },
    decodeAs = {
        require(!it.contains("=")) { "Trailing = are not supported" }
        it.decodeToByteArray(Base64UrlStrict)
    }
)

/** De-/serializes X509Certificate as Base64Url-encoded String */
object X509CertificateBase64UrlSerializer : TransformingSerializerTemplate<Certificate, ByteArray>(
    parent = ByteArrayBase64UrlSerializer,
    encodeAs = { it.asn1.toDer() },
    decodeAs = { Certificate.fromAsn1(it) }
)

/** De-/serializes X509Certificate as Base64-encoded String */
object X509CertificateBase64Serializer : TransformingSerializerTemplate<Certificate, ByteArray>(
    parent = ByteArrayBase64Serializer,
    encodeAs = { it.asn1.toDer() },
    decodeAs = { Certificate.fromAsn1(it) }
)

/** De-/serializes a public key as a Base64Url-encoded IOS encoding public key */
object IosPublicKeySerializer : TransformingSerializerTemplate<PublicKey, ByteArray>(
    parent = ByteArrayBase64UrlSerializer,
    encodeAs = PublicKey::iosEncoded,
    // TODO: medium term this needs to be replaced with a more sensible encoding
    //  but it needs to stay in sync with clients (cycle type identifier etc)
    decodeAs = { when (it[0].toUByte()) {
        ANSIECPrefix.UNCOMPRESSED.prefixUByte ->
            EcdsaPublicKey.fromIosEncoded(it)
        (BERTags.SEQUENCE or BERTags.CONSTRUCTED) ->
            RsaPublicKey.fromIosEncoded(it)
        else -> throw IllegalArgumentException("Unknown iOS Key type")
    }})

/** De-/serializes X509Certificate as collection of Base64Url-encoded Strings */
object CertificateChainBase64UrlSerializer :
    KSerializer<List<Certificate>> by ListSerializer(X509CertificateBase64UrlSerializer)

/** De-/serializes X509Certificate as collection of Base64-encoded Strings */
object CertificateChainBase64Serializer :
    KSerializer<List<Certificate>> by ListSerializer(X509CertificateBase64Serializer)

/**
 * De-/serializes the DER encodings of a certificate chain as an array of base64url strings, without parsing them.
 * Decoding rejects an empty array. [at.asitplus.signum.indispensable.pki.CertificateChain] parses the result.
 */
object EncodedCertificateChainBase64UrlSerializer : TransformingSerializerTemplate<List<ByteArray>, List<ByteArray>>(
    parent = ListSerializer(ByteArrayBase64UrlSerializer),
    encodeAs = { it },
    decodeAs = { it.requireCertificates() }
)

/**
 * De-/serializes the DER encodings of a certificate chain as an array of base64 strings, as JOSE's `x5c` does
 * (RFC 7515 Section 4.1.6), without parsing them. Decoding rejects an empty array.
 * [at.asitplus.signum.indispensable.pki.CertificateChain] parses the result.
 */
object EncodedCertificateChainBase64Serializer : TransformingSerializerTemplate<List<ByteArray>, List<ByteArray>>(
    parent = ListSerializer(ByteArrayBase64Serializer),
    encodeAs = { it },
    decodeAs = { it.requireCertificates() }
)

private fun List<ByteArray>.requireCertificates(): List<ByteArray> =
    if (isEmpty()) throw SerializationException("A certificate chain holds at least one certificate") else this
