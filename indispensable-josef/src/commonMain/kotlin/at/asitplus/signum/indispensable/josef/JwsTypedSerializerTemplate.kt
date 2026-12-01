package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.io.TransformingSerializerTemplate
import kotlinx.serialization.KSerializer

/** Creates concrete serializers for typed JWS views from a [headerSerializer] and a [payloadSerializer]. */
class JwsTypedSerializerTemplate<H : JwsHeader, P>(
    val headerSerializer: KSerializer<H>,
    val payloadSerializer: KSerializer<P>,
) {
    /** Creates a serializer for [JwsCompact] views, using the compact string form on the wire. */
    fun jwsCompactSerializer(): KSerializer<JwsCompact<H, P>> = TransformingSerializerTemplate(
        parent = JwsCompactRawStringSerializer,
        encodeAs = { it.raw },
        decodeAs = { it.typed(payloadSerializer, headerSerializer) },
    )

    /** Creates a serializer for [JwsFlattened] views, using the flattened JSON form on the wire. */
    fun jwsFlattenedSerializer(): KSerializer<JwsFlattened<H, P>> = TransformingSerializerTemplate(
        parent = JwsFlattened.Raw.serializer(),
        encodeAs = { it.raw },
        decodeAs = { it.typed(payloadSerializer, headerSerializer) },
    )

    /** Creates a serializer for [JwsGeneral] views, using the general JSON form on the wire. */
    fun jwsGeneralSerializer(): KSerializer<JwsGeneral<H, P>> = TransformingSerializerTemplate(
        parent = JwsGeneral.Raw.serializer(),
        encodeAs = { it.raw },
        decodeAs = { it.typed(payloadSerializer, headerSerializer) },
    )
}