package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.pki.CertificateChainBytes
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.StructuredCoseDecoder
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * RFC 9360: one certificate as a byte string, a chain as an array of byte strings.
 *
 * Under [at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer], the type of the item picks the read.
 * Any other decoder (a plain kotlinx `Cbor`) offers no look at the
 * item: there, it tries an array and falls back to a byte string. kotlinx checks the major type before it consumes
 * the item, so the fallback starts at the same item.
 *
 * Decoding throws a [SerializationException] for an item that is neither, and for an empty array; a
 * [CertificateChainBytes] is never empty. Decoding does not parse the certificates.
 */
object X5ChainSerializer : KSerializer<CertificateChainBytes> {
    private val chain = ListSerializer(ByteArraySerializer())
    override val descriptor: SerialDescriptor = chain.descriptor

    override fun serialize(encoder: Encoder, value: CertificateChainBytes) {
        val certificates = value.encoded
        if (certificates.size == 1) encoder.encodeSerializableValue(ByteArraySerializer(), certificates.single())
        else encoder.encodeSerializableValue(chain, certificates)
    }

    override fun deserialize(decoder: Decoder): CertificateChainBytes {
        val certificates = if (decoder is StructuredCoseDecoder) when (decoder.currentView.type) {
            CborRaw.Type.ARRAY -> decoder.decodeSerializableValue(chain)
            CborRaw.Type.BYTE_STRING -> listOf(decoder.decodeSerializableValue(ByteArraySerializer()))
            else -> throw SerializationException(
                "x5chain must be a byte string or an array of byte strings, but found ${decoder.currentView.type}"
            )
        } else try {
            decoder.decodeSerializableValue(chain)
        } catch (_: SerializationException) {
            listOf(decoder.decodeSerializableValue(ByteArraySerializer()))
        }
        if (certificates.isEmpty()) throw SerializationException("x5chain must not be empty")
        return CertificateChainBytes(certificates)
    }
}

/**
 * Reusable property serializer; crit is a nonempty array of integer/text labels.
 *
 * Decoding an empty array throws a [SerializationException]; encoding an empty list an [IllegalArgumentException].
 */
object CriticalHeadersSerializer : KSerializer<List<CoseIdentifier>> {
    private val labels = ListSerializer(CoseIdentifier.serializer())
    override val descriptor: SerialDescriptor = labels.descriptor
    override fun serialize(encoder: Encoder, value: List<CoseIdentifier>) {
        require(value.isNotEmpty()) { "crit must not be empty" }
        encoder.encodeSerializableValue(labels, value)
    }

    override fun deserialize(decoder: Decoder): List<CoseIdentifier> =
        decoder.decodeSerializableValue(labels).also { if (it.isEmpty()) throw SerializationException("crit must not be empty") }
}
