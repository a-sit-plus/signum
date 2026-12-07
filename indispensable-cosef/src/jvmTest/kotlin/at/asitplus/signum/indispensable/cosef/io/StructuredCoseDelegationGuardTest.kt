package at.asitplus.signum.indispensable.cosef.io

import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.withClue
import io.kotest.matchers.collections.shouldBeEmpty
import kotlinx.serialization.cbor.CborDecoder
import kotlinx.serialization.cbor.CborEncoder
import kotlinx.serialization.encoding.CompositeDecoder
import kotlinx.serialization.encoding.CompositeEncoder
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import java.lang.reflect.Modifier

/**
 * One kotlinx interface that [StructuredCose]'s decoder or encoder implements by delegation, with the members it was
 * reviewed against: `name(parameter types)`, suffixed with ` default` if the interface implements the member itself.
 */
private class DelegatedInterface(val type: Class<*>, val pinned: Set<String>)

/** The members [type][DelegatedInterface.type] declares itself (inherited ones belong to their own interface). */
private val DelegatedInterface.members: Set<String>
    get() = type.declaredMethods
        .filter { !Modifier.isStatic(it.modifiers) && !it.isSynthetic }
        .map { method ->
            method.name + method.parameterTypes.joinToString(", ", "(", ")") { it.simpleName } +
                if (method.isDefault) " default" else ""
        }
        .toSet()

/**
 * What to do when the members of a delegated interface changed. It names the members, and points to the review that
 * a kotlinx-serialization upgrade needs.
 */
private fun DelegatedInterface.upgradeHint(change: String, members: Set<String>): String =
    "kotlinx-serialization $change members of ${type.name}: ${members.sorted()}. StructuredCose delegates this " +
        "interface to kotlinx, so a new member may silently bypass its wrapper. Review it as described in " +
        "DEVELOPMENT.md, \"Upgrading kotlinx-serialization\": decide for each new member whether StructuredCose must " +
        "override it, then update the pinned members in StructuredCoseDelegationGuardTest."

/** Pinned against kotlinx-serialization 1.13.0. */
private val delegatedInterfaces = listOf(
    DelegatedInterface(
        Decoder::class.java,
        setOf(
            "getSerializersModule()",
            "decodeNotNullMark()",
            "decodeNull()",
            "decodeBoolean()",
            "decodeByte()",
            "decodeShort()",
            "decodeChar()",
            "decodeInt()",
            "decodeLong()",
            "decodeFloat()",
            "decodeDouble()",
            "decodeString()",
            "decodeEnum(SerialDescriptor)",
            "decodeInline(SerialDescriptor)",
            "beginStructure(SerialDescriptor)",
            "decodeSerializableValue(DeserializationStrategy) default",
            "decodeNullableSerializableValue(DeserializationStrategy) default",
        ),
    ),
    DelegatedInterface(
        CompositeDecoder::class.java,
        setOf(
            "getSerializersModule()",
            "endStructure(SerialDescriptor)",
            "decodeSequentially() default",
            "decodeElementIndex(SerialDescriptor)",
            "decodeCollectionSize(SerialDescriptor) default",
            "decodeBooleanElement(SerialDescriptor, int)",
            "decodeByteElement(SerialDescriptor, int)",
            "decodeCharElement(SerialDescriptor, int)",
            "decodeShortElement(SerialDescriptor, int)",
            "decodeIntElement(SerialDescriptor, int)",
            "decodeLongElement(SerialDescriptor, int)",
            "decodeFloatElement(SerialDescriptor, int)",
            "decodeDoubleElement(SerialDescriptor, int)",
            "decodeStringElement(SerialDescriptor, int)",
            "decodeInlineElement(SerialDescriptor, int)",
            "decodeSerializableElement(SerialDescriptor, int, DeserializationStrategy, Object)",
            "decodeNullableSerializableElement(SerialDescriptor, int, DeserializationStrategy, Object)",
        ),
    ),
    DelegatedInterface(CborDecoder::class.java, setOf("getCbor()")),
    DelegatedInterface(
        Encoder::class.java,
        setOf(
            "getSerializersModule()",
            "encodeNotNullMark() default",
            "encodeNull()",
            "encodeBoolean(boolean)",
            "encodeByte(byte)",
            "encodeShort(short)",
            "encodeChar(char)",
            "encodeInt(int)",
            "encodeLong(long)",
            "encodeFloat(float)",
            "encodeDouble(double)",
            "encodeString(String)",
            "encodeEnum(SerialDescriptor, int)",
            "encodeInline(SerialDescriptor)",
            "beginStructure(SerialDescriptor)",
            "beginCollection(SerialDescriptor, int) default",
            "encodeSerializableValue(SerializationStrategy, Object) default",
            "encodeNullableSerializableValue(SerializationStrategy, Object) default",
        ),
    ),
    DelegatedInterface(
        CompositeEncoder::class.java,
        setOf(
            "getSerializersModule()",
            "endStructure(SerialDescriptor)",
            "shouldEncodeElementDefault(SerialDescriptor, int) default",
            "encodeBooleanElement(SerialDescriptor, int, boolean)",
            "encodeByteElement(SerialDescriptor, int, byte)",
            "encodeShortElement(SerialDescriptor, int, short)",
            "encodeCharElement(SerialDescriptor, int, char)",
            "encodeIntElement(SerialDescriptor, int, int)",
            "encodeLongElement(SerialDescriptor, int, long)",
            "encodeFloatElement(SerialDescriptor, int, float)",
            "encodeDoubleElement(SerialDescriptor, int, double)",
            "encodeStringElement(SerialDescriptor, int, String)",
            "encodeInlineElement(SerialDescriptor, int)",
            "encodeSerializableElement(SerialDescriptor, int, SerializationStrategy, Object)",
            "encodeNullableSerializableElement(SerialDescriptor, int, SerializationStrategy, Object)",
        ),
    ),
    DelegatedInterface(CborEncoder::class.java, setOf("getCbor()")),
)

/**
 * Guards the design of [StructuredCose] against kotlinx-serialization upgrades.
 *
 * Its decoder and encoder implement [Decoder], [CompositeDecoder], [CborDecoder], [Encoder], [CompositeEncoder] and
 * [CborEncoder] by delegating to kotlinx, and override only the members that hand a child serializer a decoder or an
 * encoder. Delegation forwards every member a new kotlinx release adds, so the build keeps compiling even when such a
 * member bypasses the wrapper. This suite pins the members of the six interfaces and fails on an upgrade that adds,
 * removes or changes one, naming it. See `DEVELOPMENT.md`, "Upgrading kotlinx-serialization", for the review it asks
 * for.
 */
val StructuredCoseDelegationGuardTest by matrixSuite {
    data("the kotlinx interface", delegatedInterfaces, nameFn = { it.type.simpleName }) - { delegated ->
        "has no member that StructuredCose was not reviewed against" {
            val added = delegated.members - delegated.pinned
            withClue(delegated.upgradeHint("added or changed", added)) { added.shouldBeEmpty() }
        }

        "still has every member StructuredCose was reviewed against" {
            val removed = delegated.pinned - delegated.members
            withClue(delegated.upgradeHint("removed or changed", removed)) { removed.shouldBeEmpty() }
        }
    }
}
