package at.asitplus.signum.indispensable.cosef.legacy

import at.asitplus.signum.indispensable.cosef.*

import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.io.Base64Strict
import at.asitplus.signum.indispensable.io.TransformingSerializerTemplate
import io.matthewnelson.encoding.base64.Base64
import io.matthewnelson.encoding.core.Decoder.Companion.decodeToByteArray
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.KSerializer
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
        element("unprotectedHeader", CoseHeader.serializer().descriptor)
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
        val protectedHeader = wire.protectedHeader
        // Preserve the old heuristic only in the compatibility fixture; production APIs require an algorithm.
        val signature = if (protectedHeader.algorithm == null && wire.unprotectedHeader?.algorithm == null) {
            if (wire.rawAuthBytes.size < 2048) at.asitplus.signum.indispensable.sign.EcdsaSignature.fromP1363Bytes(wire.rawAuthBytes)
            else at.asitplus.signum.indispensable.sign.RsaSignature(wire.rawAuthBytes)
        } else COSE.getSignature(wire.rawAuthBytes, protectedHeader, wire.unprotectedHeader)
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

