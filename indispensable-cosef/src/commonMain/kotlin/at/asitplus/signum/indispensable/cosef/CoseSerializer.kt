package at.asitplus.signum.indispensable.cosef

import kotlinx.serialization.decodeFromByteArray

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.io.Base64Strict
import at.asitplus.signum.indispensable.io.TransformingSerializerTemplate
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.RsaSignature
import io.matthewnelson.encoding.base64.Base64
import io.matthewnelson.encoding.core.Decoder.Companion.decodeToByteArray
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.cbor.CborEncoder
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.descriptors.buildClassSerialDescriptor
import kotlinx.serialization.encodeToByteArray
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonDecoder

object CoseBytesWireFormatSerializer : KSerializer<CoseBytes> {
    override val descriptor: SerialDescriptor = buildClassSerialDescriptor("CoseBytes") {
        element("protectedHeader", ProtectedCoseHeaderSerializer.descriptor)
        element("unprotectedHeader", CoseHeaderSerializer.descriptor)
        element("payload", ByteArraySerializer().descriptor, isOptional = true)
        element("authTag", ByteArraySerializer().descriptor)
    }
    override fun serialize(encoder: Encoder, value: CoseBytes) {
        if (encoder is CborEncoder) {
            encoder.encodeSerializableValue(CoseBytes.serializer(), value)
        } else {
            val bytes = coseCompliantSerializer.encodeToByteArray(value)
            encoder.encodeString(bytes.encodeToString(Base64Strict))
        }
    }

    override fun deserialize(decoder: Decoder): CoseBytes {
        return if (decoder is JsonDecoder) {
            val bytes = decoder.decodeString().decodeToByteArray(Base64())
            coseCompliantSerializer.decodeFromByteArray(CoseBytes.serializer(), bytes)
        } else {
            decoder.decodeSerializableValue(CoseBytes.serializer())
        }
    }
}

/**
 * Serializes [CoseSigned] with a typed payload, by using its [CoseSigned.wireFormat].
 * Also handles deserialization of the bytes.
 */
class CoseSignedSerializer<P : Any?>(
    private val parameterSerializer: KSerializer<P>,
) : TransformingSerializerTemplate<CoseSigned<P>, CoseBytes>(
    parent = CoseBytesWireFormatSerializer,
    serialName = "CoseSigned",
    encodeAs = { it.wireFormat },
    decodeAs = { wire ->
        val signature = wire.rawAuthBytes.toSignature(wire.protectedHeader, wire.unprotectedHeader)
        CoseSigned(
            payload = wire.payload.toNullablePayload(parameterSerializer),
            signature = signature,
            wireFormat = wire
        )
    }
)

/**
 * Serializes [CoseMac] with a typed payload, by using its [CoseMac.wireFormat].
 * Also handles deserialization of the bytes.
 */
class CoseMacSerializer<P : Any?>(
    private val parameterSerializer: KSerializer<P>,
) : TransformingSerializerTemplate<CoseMac<P>, CoseBytes>(
    parent = CoseBytesWireFormatSerializer,
    serialName = "CoseMac",
    encodeAs = { it.wireFormat },
    decodeAs = { wire ->
        val tag = wire.rawAuthBytes
        CoseMac(
            payload = wire.payload.toNullablePayload(parameterSerializer),
            tag = tag,
            wireFormat = wire
        )
    }
)

/**
 * `nil` stays `null`, while an empty byte string is passed on (and decodes to an empty [ByteArray], but fails for
 * typed payloads, as zero bytes are no CBOR data item).
 */
private fun <P : Any?> ByteArray?.toNullablePayload(serializer: KSerializer<P>): P? =
    this?.toTypedPayload(serializer)

private fun ByteArray.toSignature(
    protectedHeader: CoseHeader,
    unprotectedHeader: CoseHeader?,
): Signature {
    val algorithm = protectedHeader.algorithm ?: unprotectedHeader?.algorithm
    if (algorithm is CoseAlgorithm.Signature.Custom) return try {
        ServiceLoader.load<CoseAlgorithmProvider>().get(algorithm) { parseCoseSignature(it, this@toSignature) }
    } catch (failure: UnsupportedCryptoException) {
        throw SerializationException("Cannot parse COSE signature of algorithm $algorithm", failure)
    }
    return if (protectedHeader.usesEC() ?: unprotectedHeader?.usesEC() ?: (size < 2048))
        EcdsaSignature.fromP1363Bytes(this)
    else
        RsaSignature(this)
}

/**
 * Decodes the content of the payload byte string deterministically:
 * - [ByteArraySerializer]: the bytes as they are (they need not be CBOR at all),
 * - [CborRaw.ByteStringSerializer]: the bytes as a [CborRaw] (the payload bytes are the CBOR data item, no further
 *   byte string layer is expected),
 * - any other serializer: an embedded CBOR data item (a byte string tagged with 24, as written by
 *   [CoseSigned.create]/[CoseMac.create]) is decoded from the content of that byte string, everything else is
 *   decoded directly.
 */
private fun <P : Any?> ByteArray.toTypedPayload(serializer: KSerializer<P>): P {
    @Suppress("UNCHECKED_CAST")
    return when (serializer) {
        ByteArraySerializer() -> this as P
        CborRaw.ByteStringSerializer -> CborRaw.deserialize(this) as P
        else -> {
            val raw = CborRaw.deserialize(this)
            if (raw.tags == EMBEDDED_CBOR_TAGS && raw.type == CborRaw.Type.BYTE_STRING)
                coseCompliantSerializer.decodeFromByteArray(serializer, raw.untagged.bytes())
            else
                coseCompliantSerializer.decodeFromByteArray(serializer, this)
        }
    }
}

private val EMBEDDED_CBOR_TAGS = listOf(24uL)

private fun CoseHeader.usesEC(): Boolean? = when (algorithm) {
    null -> certificateChain?.firstOrNull()
                ?.let { Certificate.fromAsn1(it) }
        ?.let { it.signatureAlgorithm is EcdsaAlgorithm }
    is CoseAlgorithm.Signature -> (algorithm.algorithm is EcdsaAlgorithm)
    else -> false
}
