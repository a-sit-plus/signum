package at.asitplus.signum.indispensable

import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import at.asitplus.signum.internals.contentDeepEquals
import at.asitplus.signum.internals.contentDeepHashCode
import at.asitplus.signum.indispensable.io.ByteArrayBase64UrlSerializer
import at.asitplus.signum.indispensable.io.NonEmptyByteArrayListBase64UrlSerializer
import at.asitplus.signum.indispensable.io.IosPublicKeySerializer
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.RsaPublicKey
import at.asitplus.signum.indispensable.sign.asn1
import at.asitplus.signum.indispensable.sign.fromAsn1
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.Transient
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonEncoder
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.JsonClassDiscriminator

@Serializable
@JsonClassDiscriminator("typ")
sealed interface Attestation {
    companion object {
        fun fromJSON(v: String) = Json.decodeFromString<Attestation>(v)
    }
}

/**
 * A self-signed certificate for the key, which attests nothing beyond possession of the key. Decoding keeps the
 * certificate as DER bytes in [rawCertificate]; [certificate] parses it.
 */
@Serializable
@SerialName("self")
class SelfAttestation private constructor(
    /** The DER encoding of the certificate, as received. */
    @Serializable(with=ByteArrayBase64UrlSerializer::class)
    @SerialName("x5c")
    val rawCertificate: ByteArray,
    @Transient
    private val known: Certificate? = null,
) : Attestation {

    /** Creates the attestation from [rawCertificate], the DER encoding of the certificate. */
    constructor(rawCertificate: ByteArray) : this(rawCertificate, null)

    /** Creates the attestation from [certificate], which [SelfAttestation.certificate] then returns as it is. */
    constructor(certificate: Certificate) : this(certificate.asn1.toDer(), certificate)

    /**
     * The certificate, parsed from [rawCertificate] on first access. A failure is not cached: every access parses
     * again and throws again.
     * @throws IllegalArgumentException (a [SerializationException] is one) or [at.asitplus.awesn1.Asn1Exception] if
     * [rawCertificate] is no valid certificate
     */
    val certificate: Certificate by lazy { known ?: Certificate.fromAsn1(rawCertificate) }

    override fun equals(other: Any?): Boolean =
        this === other || (other is SelfAttestation && rawCertificate.contentEquals(other.rawCertificate))

    override fun hashCode(): Int = rawCertificate.contentHashCode()

    override fun toString(): String = "SelfAttestation(${rawCertificate.size} bytes)"
}

/**
 * An Android Key Attestation. Decoding keeps the attestation certificate chain as DER bytes in [rawCertificateChain];
 * [certificateChain] parses it.
 *
 * @throws kotlinx.serialization.SerializationException (an [IllegalArgumentException]) if [rawCertificateChain] is
 * empty
 */
@Serializable
@SerialName("android-key")
class AndroidKeystoreAttestation (
    /** The DER encodings of the attestation certificate chain, leaf first, as received. */
    @Serializable(with=NonEmptyByteArrayListBase64UrlSerializer::class)
    @SerialName("x5c")
    val rawCertificateChain: List<ByteArray>) : Attestation {
    init {
        if (rawCertificateChain.isEmpty()) throw SerializationException("An Android key attestation needs a certificate chain")
    }

    /**
     * The attestation certificate chain, leaf first, parsed from [rawCertificateChain] by [CertificateChain] on first
     * access. A failure is not cached: every access parses again and throws again.
     * @throws IllegalArgumentException (a [SerializationException] is one) or [at.asitplus.awesn1.Asn1Exception] if a
     * certificate is no valid certificate
     */
    val certificateChain: CertificateChain by lazy { CertificateChain(rawCertificateChain) }

    override fun equals(other: Any?): Boolean =
        this === other || (other is AndroidKeystoreAttestation && rawCertificateChain.contentDeepEquals(other.rawCertificateChain))

    override fun hashCode(): Int = rawCertificateChain.contentDeepHashCode()

    override fun toString(): String = "AndroidKeystoreAttestation(${rawCertificateChain.size} certificates)"

    companion object {
        operator fun invoke(certificateChain: CertificateChain) = AndroidKeystoreAttestation(certificateChain.map { it.asn1.toDer() })
    }
}

val StrictJson = Json { ignoreUnknownKeys = true; isLenient = false }

@Serializable
@SerialName("ios-appattest")
data class IosHomebrewAttestation(
    @Serializable(with=ByteArrayBase64UrlSerializer::class)
    val attestation: ByteArray,
    @Serializable(with=ByteArrayBase64UrlSerializer::class)
    val clientDataJSON: ByteArray): Attestation {

    companion object { const val THE_PURPOSE = "ios app-attest: secure enclave protected key" }

    @Serializable(with = ClientData.Serializer::class)
    @ConsistentCopyVisibility
    data class ClientData private constructor(
        private val purpose: String,
        val publicKey: PublicKey,
        val challenge: ByteArray,
    ) {
        constructor(publicKey: PublicKey, challenge: ByteArray) :
            this(THE_PURPOSE, publicKey, challenge)

        internal fun assertValidity() { if (purpose != THE_PURPOSE) throw IllegalStateException("Invalid purpose") }

        /**
         * Computes the ByteArray that is used to compute the client data hash input for `DCAppAttest`.
         * This is effectively the ByteArray-Representation of this data's JSON encoding.
         */
        fun prepareDigestInput(): ByteArray = Json.encodeToString(this).encodeToByteArray()

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other == null || this::class != other::class) return false

            other as ClientData

            if (purpose != other.purpose) return false
            if (publicKey != other.publicKey) return false
            return challenge.contentEquals(other.challenge)
        }

        override fun hashCode(): Int {
            var result = purpose.hashCode()
            result = 31 * result + publicKey.hashCode()
            result = 31 * result + challenge.contentHashCode()
            return result
        }

        @OptIn(SignumInternals::class)
        object Serializer : KSerializer<ClientData> {
            override val descriptor: SerialDescriptor = LegacyClientDataWire.serializer().descriptor

            override fun serialize(encoder: Encoder, value: ClientData) {
                if (value.publicKey.isLegacyIosKey()) {
                    encoder.encodeSerializableValue(
                        LegacyClientDataWire.serializer(),
                        LegacyClientDataWire(value.purpose, value.publicKey, value.challenge)
                    )
                } else {
                    if (encoder !is JsonEncoder) throw SerializationException("ClientData v2 requires a JSON encoder")
                    encoder.encodeSerializableValue(
                        Version2ClientDataWire.serializer(),
                        Version2ClientDataWire(value.purpose, value.publicKey.asn1.toDer(), value.challenge, 2)
                    )
                }
            }

            override fun deserialize(decoder: Decoder): ClientData {
                if (decoder !is JsonDecoder) {
                    return decoder.decodeSerializableValue(LegacyClientDataWire.serializer()).toClientData()
                }
                val obj = decoder.decodeJsonElement() as? JsonObject
                    ?: throw SerializationException("ClientData must be a JSON object")
                val version = obj["version"]
                    ?: return decoder.json.decodeFromJsonElement(LegacyClientDataWire.serializer(), obj).toClientData()
                if (version !is JsonPrimitive || version.isString || version.content != "2") {
                    throw SerializationException("Unsupported ClientData version")
                }
                val wire = decoder.json.decodeFromJsonElement(Version2ClientDataWire.serializer(), obj)
                val publicKey = PublicKey.fromAsn1(wire.publicKey)
                if (publicKey is PublicKey.Unknown) {
                    throw SerializationException("No key format provider decoded the v2 public key")
                }
                return ClientData(wire.purpose, publicKey, wire.challenge)
            }

            private fun LegacyClientDataWire.toClientData() = ClientData(purpose, publicKey, challenge)
        }
    }

    val parsedClientData: ClientData by lazy {
        // invalid UTF-8 is malformed, not replaced: different bytes must not parse to the same client data
        val json = try {
            clientDataJSON.decodeToString(throwOnInvalidSequence = true)
        } catch (e: CharacterCodingException) {
            throw SerializationException("clientDataJSON is not valid UTF-8", e)
        }
        StrictJson.decodeFromString<ClientData>(json).also(ClientData::assertValidity)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is IosHomebrewAttestation) return false

        if (!attestation.contentEquals(other.attestation)) return false
        return clientDataJSON.contentEquals(other.clientDataJSON)
    }

    override fun hashCode(): Int {
        var result = attestation.contentHashCode()
        result = 31 * result + clientDataJSON.contentHashCode()
        return result
    }
}

@Serializable
@SerialName("at.asitplus.signum.indispensable.IosHomebrewAttestation.ClientData")
private data class LegacyClientDataWire(
    val purpose: String,
    @Serializable(with = IosPublicKeySerializer::class)
    val publicKey: PublicKey,
    @Serializable(with = ByteArrayBase64UrlSerializer::class)
    val challenge: ByteArray,
)

@Serializable
private data class Version2ClientDataWire(
    val purpose: String,
    @Serializable(with = ByteArrayBase64UrlSerializer::class)
    val publicKey: ByteArray,
    @Serializable(with = ByteArrayBase64UrlSerializer::class)
    val challenge: ByteArray,
    val version: Int,
)

private fun PublicKey.isLegacyIosKey(): Boolean = when (this) {
    is RsaPublicKey -> true
    is EcdsaPublicKey -> curve.isBuiltIn
    else -> false
}

val Attestation.jsonEncoded: String get() = Json.encodeToString(this)
