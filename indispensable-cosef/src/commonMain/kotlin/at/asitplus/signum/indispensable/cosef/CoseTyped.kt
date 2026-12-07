package at.asitplus.signum.indispensable.cosef

import kotlinx.serialization.KSerializer

/**
 * Typed header and payload views over a retained raw COSE message [raw]: [CoseSign1], [CoseMac0] and [CoseSign].
 *
 * This mirrors `JwsTyped` of _Indispensable Josef_. Create signed or MACed values through [CoseSigner] and
 * [CoseMacCreator], and decode received ones from their raw representation ([CoseRaw]) with `typed`.
 * Typed views serialize through [raw], so the protected header, payload and signature or tag bytes are written back
 * unchanged.
 * Typed decoding does not verify signatures or MACs, and does not establish key trust.
 */
sealed class CoseTyped<out R : CoseRaw, out H : CoseHeader, out P> {
    /** The raw message this view was decoded from or created as. */
    abstract val raw: R

    /** The decoded payload, `null` only for a detached payload (`nil` on the wire). */
    abstract val payload: P?

    /** The CBOR encoding of [raw], with its COSE tag if [tagged], see [CoseRaw.encodeToByteArray]. */
    fun encodeToByteArray(tagged: Boolean = false): ByteArray = raw.encodeToByteArray(tagged)

    /** The string form of [raw]. */
    final override fun toString(): String = raw.toString()
}

/** Creates serializers for typed COSE views from a [headerSerializer] and a [payloadSerializer]. */
class CoseTypedSerializerTemplate<H : CoseHeader, P>(
    val headerSerializer: KSerializer<H>,
    val payloadSerializer: KSerializer<P>,
) {
    /** Creates a serializer for [CoseSign1] views. */
    fun coseSign1Serializer(): KSerializer<CoseSign1<H, P>> = CoseSign1Serializer(headerSerializer, payloadSerializer)

    /** Creates a serializer for [CoseMac0] views. */
    fun coseMac0Serializer(): KSerializer<CoseMac0<H, P>> = CoseMac0Serializer(headerSerializer, payloadSerializer)

    /** Creates a serializer for [CoseSign] views, whose signatures use [signerHeaderSerializer]. */
    fun <S : CoseHeader> coseSignSerializer(signerHeaderSerializer: KSerializer<S>): KSerializer<CoseSign<H, S, P>> =
        CoseSignSerializer(headerSerializer, signerHeaderSerializer, payloadSerializer)
}
