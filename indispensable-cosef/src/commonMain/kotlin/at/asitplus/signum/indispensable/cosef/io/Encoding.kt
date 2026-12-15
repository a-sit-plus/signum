package at.asitplus.signum.indispensable.cosef.io

import at.asitplus.signum.SignumInternals
import io.matthewnelson.encoding.base16.Base16
import io.matthewnelson.encoding.base16.Base16ConfigBuilder
import kotlinx.serialization.BinaryFormat
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.cbor.Cbor
import kotlinx.serialization.cbor.CborDecoder
import kotlinx.serialization.cbor.CborEncoder
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * The CBOR format for COSE. Encode and decode COSE structures, [CborRaw] values and your own classes that embed them
 * with it.
 *
 * It builds on kotlinx's [Cbor.CoseCompliant] preset, with `ignoreUnknownKeys` and `alwaysUseByteString` enabled, and
 * kotlinx still does the work (annotations, null handling, polymorphism, inline classes). On top of that, it keeps
 * every [CborRaw] byte-exact, tags included, at any depth: the unprotected header of a COSE message embedded in your own
 * class survives decoding and re-encoding down to its bytes. Encoding is either byte-exact or fails with a
 * [SerializationException], never something in between.
 *
 * **What it costs:** every decode parses the input twice, once to validate it and find the raw slices, and once with
 * kotlinx. Output that holds raw values is parsed once more, to splice them in.
 *
 * **What it guarantees for untrusted input:** the first parse rejects input whose declared lengths exceed what it
 * holds, and nesting deeper than 256 levels (tags included), before kotlinx allocates anything. Decoding stays linear
 * in the input size. A future switch to kotlinx's own structured CBOR keeps this guarantee. The input size itself is
 * not capped: that is up to you (see "Decoding Untrusted Input" in the _Indispensable_ manual,
 * <https://a-sit-plus.github.io/signum/indispensable/#decoding-untrusted-input>).
 *
 * **Deep nesting needs stack.** kotlinx decodes nested items recursively, so nesting that the first parse accepts can
 * still overflow a small thread stack. We test [CborRaw] values nested 64 levels deep on every target with its default
 * thread stack size (512 KB on Apple background threads); deeper nesting may need a larger stack.
 *
 * **It does not sort map keys.** Entries are written in the order kotlinx encodes them, not in the deterministic order
 * of RFC 8949 Section 4.2.1. Indefinite-length input (RFC 8949 Section 3.2) decodes, and a [CborRaw] keeps it as
 * received, also when it is encoded again; everything else is encoded with definite lengths.
 *
 * **No other format handles [CborRaw].** A plain [Cbor] cannot see the bytes or the tags of an item, so a [CborRaw],
 * every COSE message, and decoding a `CoseKey` or `CoseKeySet` throw a [SerializationException] there, naming this
 * format. Code that needs a [Cbor] for its own types, which hold no [CborRaw], configures one itself.
 *
 * Behind it is our own format, `StructuredCose`, which wraps kotlinx's [Cbor] because kotlinx-serialization-cbor has no
 * structured CBOR in a release yet. It is exposed as a plain [BinaryFormat] on purpose: once a kotlinx release supports
 * structured CBOR, we can switch to it without breaking your code.
 *
 * **Upgrade kotlinx.serialization at your own risk.** `StructuredCose` delegates to kotlinx's decoder and encoder, so
 * every kotlinx upgrade risks a breaking change that we must review by hand. A test pins the kotlinx members we
 * delegate, so an upgrade that adds one fails our build first.
 */
val coseCompliantSerializer: BinaryFormat get() = @OptIn(SignumInternals::class) structuredCose

/** The implementation behind [coseCompliantSerializer]; [StructuredCose.cbor] is the plain [Cbor] it delegates to. */
@OptIn(SignumInternals::class)
internal val structuredCose: StructuredCose by lazy {
    StructuredCose(Cbor(from = Cbor.CoseCompliant) {
        ignoreUnknownKeys = true
        alwaysUseByteString = true
    })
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
 * content types (RFC 9052 Section 3). Integers outside the [Int] range are rejected.
 *
 * Under [StructuredCose], the type of [StructuredCoseDecoder.currentView] picks the read, and the integer's range is
 * checked on that item, so an integer beyond the [Long] range is rejected instead of wrapping around, as it does in
 * kotlinx's [Decoder.decodeLong].
 *
 * Any other decoder (a plain kotlinx `Cbor`, which is fine for types without [CborRaw]) offers no look at the item.
 * There, it tries an integer and falls back to a text string. kotlinx checks the major type before it consumes the
 * item (it only consumes preceding tags, which it discards anyway), so the fallback starts at the same item. Integers
 * beyond the [Long] range wrap around there, as kotlinx reads them.
 *
 * @throws SerializationException if the item is neither an integer nor a text string, or an integer out of
 * [Int] range
 */
internal inline fun <T> Decoder.decodeIntOrText(fromInt: (Int) -> T, fromText: (String) -> T): T {
    if (this is StructuredCoseDecoder) {
        val raw = currentView
        return when (raw.type) {
            CborRaw.Type.UNSIGNED_INT, CborRaw.Type.NEGATIVE_INT -> {
                val number = raw.long()
                val _ = decodeLong()
                fromInt(number.toIntExact())
            }

            CborRaw.Type.TEXT_STRING -> fromText(decodeString())
            else -> throw SerializationException("Expected a CBOR integer or text string, but found ${raw.type}")
        }
    }
    val number = try {
        decodeLong()
    } catch (_: SerializationException) {
        return fromText(decodeString())
    }
    return fromInt(number.toIntExact())
}

/**
 * Strict Base16 encoder
 */
val Base16Strict = Base16(config = Base16ConfigBuilder().apply {
    strict()
}.build())


/**
 * A [value] that is encoded as a CBOR byte string holding the value's own CBOR encoding (`bstr .cbor T`,
 * RFC 8610 Section 3.8.4), together with the bytes it was decoded from ([serialized]). No tag 24 is added.
 *
 * Use it in your own `@Serializable` classes for a field whose exact bytes matter, such as data that is hashed or
 * signed as received. [ByteStringWrapperSerializer] does the work:
 * * Decoding keeps the content of the byte string in [serialized] and decodes [value] from it, with the format at hand
 *   (under [coseCompliantSerializer], [CborRaw] values in it stay byte-exact as well).
 * * Encoding writes [serialized] unchanged if it is not empty, so a decoded wrapper re-encodes byte-exactly. Otherwise,
 *   it encodes [value] with the format at hand. **[serialized] is not checked against [value]**: to change the value,
 *   create a new wrapper without [serialized].
 *
 * Through [coseCompliantSerializer], the byte string needs no annotation. A plain kotlinx `Cbor` without
 * `alwaysUseByteString` writes the bytes as an array of integers unless the property is annotated with `@ByteString`.
 *
 * It is not a payload type for COSE messages: they embed typed payloads themselves, and reject a `ByteStringWrapper`.
 *
 * [equals] and [hashCode] compare [value] only, not [serialized].
 */
@Serializable(with = ByteStringWrapperSerializer::class)
class ByteStringWrapper<T>(
    /** The wrapped value. */
    val value: T,
    /** The content of the byte string this wrapper was decoded from, or empty to encode [value] afresh. */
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

/**
 * Serializes a [ByteStringWrapper] as a CBOR byte string holding the CBOR encoding of its value, using
 * [dataSerializer] for the value. See [ByteStringWrapper] for what decoding keeps and what encoding writes.
 *
 * The nested value is encoded and decoded with the format at hand: [coseCompliantSerializer] under
 * [coseCompliantSerializer] (so that [CborRaw] values in it stay byte-exact), a plain kotlinx `Cbor` under that `Cbor`,
 * and [coseCompliantSerializer] under any other format.
 */
@OptIn(ExperimentalSerializationApi::class)
class ByteStringWrapperSerializer<T>(private val dataSerializer: KSerializer<T>) :
    KSerializer<ByteStringWrapper<T>> {

    override val descriptor: SerialDescriptor = dataSerializer.descriptor

    override fun serialize(encoder: Encoder, value: ByteStringWrapper<T>) {
        val bytes = value.serialized.takeIf { it.isNotEmpty() }
            ?: when (encoder) {
                is StructuredCoseEncoder -> @OptIn(SignumInternals::class)encoder.format
                is CborEncoder -> encoder.cbor
                else -> coseCompliantSerializer
            }.encodeToByteArray(dataSerializer, value.value)
        encoder.encodeSerializableValue(ByteArraySerializer(), bytes)
    }

    override fun deserialize(decoder: Decoder): ByteStringWrapper<T> {
        val bytes = decoder.decodeSerializableValue(ByteArraySerializer())
        val format: BinaryFormat = when (decoder) {
            is StructuredCoseDecoder -> @OptIn(SignumInternals::class)decoder.format
            is CborDecoder -> decoder.cbor
            else -> coseCompliantSerializer
        }
        val value = format.decodeFromByteArray(dataSerializer, bytes)
        return ByteStringWrapper(value, bytes)
    }
}
