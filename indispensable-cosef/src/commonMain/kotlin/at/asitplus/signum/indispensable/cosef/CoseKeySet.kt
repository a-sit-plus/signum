package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.CborRawSkipSerializer
import at.asitplus.signum.indispensable.cosef.io.StructuredCoseDecoder
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.cosef.io.needsStructuredCose
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * A COSE key set (`COSE_KeySet`, [RFC 9052 Section 7](https://www.rfc-editor.org/rfc/rfc9052.html#section-7)): an
 * array of [CoseKey]s, the COSE counterpart of a JWK Set. Encode and decode it with [coseCompliantSerializer].
 *
 * Decoding does not skip keys it cannot use (a known limitation, shared with _Indispensable Josef_'s `JsonWebKeySet`;
 * see "Unknown Values" in the manual): a key with an unknown `kty` stays in [keys] with a `null` [CoseKey.type], and a
 * single malformed key fails the whole set.
 */
@Serializable(with = CoseKeySetSerializer::class)
data class CoseKeySet(
    /** The keys of this set, in the order of the array. */
    val keys: List<CoseKey>,
)

/**
 * Serializes a [CoseKeySet] as the COSE_KeySet array (RFC 9052 Section 7). Decoding works with
 * [coseCompliantSerializer] only and reads every key as [CoseKeySerializer] does; an item that is no array, or a
 * malformed key, fails with a [SerializationException]. Encoding works with a plain kotlinx `Cbor` too.
 */
object CoseKeySetSerializer : KSerializer<CoseKeySet> {
    private val listSerializer = ListSerializer(CoseKeySerializer)

    override val descriptor: SerialDescriptor = listSerializer.descriptor

    override fun serialize(encoder: Encoder, value: CoseKeySet) =
        encoder.encodeSerializableValue(listSerializer, value.keys)

    override fun deserialize(decoder: Decoder): CoseKeySet {
        if (decoder !is StructuredCoseDecoder) throw needsStructuredCose()
        val raw = decoder.currentRaw
        decoder.decodeSerializableValue(CborRawSkipSerializer)
        if (raw.type != CborRaw.Type.ARRAY) throw SerializationException("A COSE_KeySet is an array, not ${raw.type}")
        return CoseKeySet(raw.items().map(::coseKeyFromRaw))
    }
}
