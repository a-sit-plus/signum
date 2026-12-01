package at.asitplus.signum.indispensable.cosef.io

import io.matthewnelson.encoding.base16.Base16
import io.matthewnelson.encoding.base16.Base16ConfigBuilder
import kotlinx.serialization.DeserializationStrategy
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.cbor.Cbor
import kotlinx.serialization.cbor.CborDecoder
import kotlinx.serialization.cbor.CborEncoder
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.CompositeDecoder
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * CBOR Serializer, preconfigured with COSE-compliant settings.
 * Ignores unknown keys and always uses ByteString encoding.
 *
 *
 * **DOES NOT SORT KEYS!**
 */
@OptIn(ExperimentalSerializationApi::class)
val coseCompliantSerializer by lazy {
    Cbor(from = Cbor.CoseCompliant) {
        ignoreUnknownKeys = true
        alwaysUseByteString = true
    }
}


/**
 * Decodes a CBOR integer that must fit into an [Int].
 *
 * Unlike [Decoder.decodeInt], which also accepts `0..UInt.MAX_VALUE` and silently wraps values above
 * [Int.MAX_VALUE] to negative numbers, this rejects every value outside the [Int] range.
 *
 * @throws SerializationException if the item is no integer, or out of [Int] range
 */
internal fun Decoder.decodeIntExact(): Int = decodeLong().toIntExact()

private fun Long.toIntExact(): Int =
    if (this in Int.MIN_VALUE..Int.MAX_VALUE) toInt()
    else throw SerializationException("CBOR integer $this is out of range for an Int")

/**
 * Decodes a CBOR value that is either an integer or a text string (`int / tstr`), as used for COSE labels and
 * content types.
 *
 * The CBOR parser checks the major type before consuming the item itself (only preceding tags are consumed, which
 * kotlinx.serialization discards anyway), so falling back to a text string after a failed integer decode is safe.
 * Integers outside the [Int] range are rejected, without falling back.
 *
 * @throws SerializationException if the item is neither an integer nor a text string, or an integer out of
 * [Int] range
 */
internal inline fun <T> Decoder.decodeIntOrText(fromInt: (Int) -> T, fromText: (String) -> T): T {
    val number = try {
        decodeLong()
    } catch (_: SerializationException) {
        return fromText(decodeString())
    }
    return fromInt(number.toIntExact())
}

/** Result of [decodeElementFirstOf]: which alternative matched, and its decoded value. */
internal sealed class FirstOf<out A, out B> {
    class First<out A>(val value: A?) : FirstOf<A, Nothing>()
    class Second<out B>(val value: B?) : FirstOf<Nothing, B>()

    /** The decoded value, regardless of the alternative. */
    val decoded: Any?
        get() = when (this) {
            is First -> value
            is Second -> value
        }
}

/**
 * Decodes the (nullable) element at [index] with [first], or, if [first] rejects the item, with [second].
 * A CBOR `null` decodes to [FirstOf.First] with a `null` value.
 *
 * **Safety contract:** [first] must reject an item by its major type *before* consuming any part of it, so that
 * [second] starts at the same item. This holds for alternatives that start with reading a byte string, text string,
 * array, integer or boolean (only tags preceding the item are consumed, which kotlinx.serialization discards
 * anyway). It does not hold for alternatives that consume a value before validating it (e.g. range-checked
 * integers via [Decoder.decodeInt], or structures that fail on their content), which may therefore only be used
 * as [second].
 */
internal fun <A : Any, B : Any> CompositeDecoder.decodeElementFirstOf(
    descriptor: SerialDescriptor,
    index: Int,
    first: DeserializationStrategy<A?>,
    second: DeserializationStrategy<B?>,
): FirstOf<A, B> = try {
    FirstOf.First(decodeNullableSerializableElement(descriptor, index, first))
} catch (_: SerializationException) {
    FirstOf.Second(decodeNullableSerializableElement(descriptor, index, second))
}


/**
 * Strict Base16 encoder
 */
val Base16Strict = Base16(config = Base16ConfigBuilder().apply {
    strict()
}.build())


/**
 * Use this class if you'll need to serialize a complex type as a byte string before encoding it,
 * i.e. as it is the case with the protected header in COSE structures.
 *
 * An example for a COSE header data class would be:
 *
 * ```
 * @Serializable
 * data class CoseHeader(
 *     @CborLabel(1)
 *     @SerialName("alg")
 *     val alg: Int? = null
 * )
 *
 * @Serializable
 * data class CoseSigned(
 *     @ByteString
 *     @CborLabel(1)
 *     @SerialName("protectedHeader")
 *     val protectedHeader: ByteStringWrapper<CoseHeader>,
 * )
 * ```
 *
 * Serializing this `CoseHeader` object would result in `a10143a10126`, in diagnostic notation:
 *
 * ```
 * A1           # map(1)
 *    01        # unsigned(1)
 *    43        # bytes(3)
 *       A10126 # "\xA1\u0001&"
 * ```
 *
 * so the `protectedHeader` got serialized first and then encoded as a `@ByteString`.
 *
 * Note that `equals()` and `hashCode()` only use `value`, not `serialized`.
 */
@Serializable(with = ByteStringWrapperSerializer::class)
class ByteStringWrapper<T>(
    val value: T,
    val serialized: ByteArray = byteArrayOf()
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as ByteStringWrapper<*>

        return value == other.value
    }

    override fun hashCode(): Int {
        return value?.hashCode() ?: 0
    }

    override fun toString(): String {
        return "ByteStringWrapper(value=$value, serialized=${serialized.contentToString()})"
    }
}

@OptIn(ExperimentalSerializationApi::class)
class ByteStringWrapperSerializer<T>(private val dataSerializer: KSerializer<T>) :
    KSerializer<ByteStringWrapper<T>> {

    override val descriptor: SerialDescriptor = dataSerializer.descriptor

    override fun serialize(encoder: Encoder, value: ByteStringWrapper<T>) {
        val bytes = value.serialized.takeIf { it.isNotEmpty() }
            ?: (if (encoder is CborEncoder) encoder.cbor else coseCompliantSerializer)
                .encodeToByteArray(dataSerializer, value.value)
        encoder.encodeSerializableValue(ByteArraySerializer(), bytes)
    }

    override fun deserialize(decoder: Decoder): ByteStringWrapper<T> {
        val bytes = decoder.decodeSerializableValue(ByteArraySerializer())
        val value = (if (decoder is CborDecoder) decoder.cbor else coseCompliantSerializer)
            .decodeFromByteArray(dataSerializer, bytes)
        return ByteStringWrapper(value, bytes)
    }
}
