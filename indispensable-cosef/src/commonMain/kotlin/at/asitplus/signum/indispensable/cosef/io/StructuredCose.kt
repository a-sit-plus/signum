@file:OptIn(ExperimentalSerializationApi::class, SealedSerializationApi::class, SignumInternals::class)

package at.asitplus.signum.indispensable.cosef.io

import kotlinx.serialization.builtins.serializer
import at.asitplus.signum.SignumInternals
import kotlinx.serialization.BinaryFormat
import kotlinx.serialization.DeserializationStrategy
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SealedSerializationApi
import kotlinx.serialization.SerializationException
import kotlinx.serialization.SerializationStrategy
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.cbor.Cbor
import kotlinx.serialization.cbor.CborArray
import kotlinx.serialization.cbor.CborDecoder
import kotlinx.serialization.cbor.CborEncoder
import kotlinx.serialization.cbor.CborLabel
import kotlinx.serialization.descriptors.PolymorphicKind
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.descriptors.StructureKind
import kotlinx.serialization.encoding.CompositeDecoder
import kotlinx.serialization.encoding.CompositeEncoder
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.modules.SerializersModule

/**
 * The CBOR format behind [coseCompliantSerializer]. It keeps every [CborRaw] byte-exact, tags included, at any depth,
 * which a plain kotlinx [Cbor] cannot.
 *
 * **Why it exists:** kotlinx-serialization-cbor has no structured CBOR in a release. It hands a serializer a [Decoder]
 * and nothing else: neither the bytes of the item nor its tags (RFC 8949 Section 3.4), because the decoder consumes
 * those before any serializer sees the item. So a plain [Cbor] cannot keep a [CborRaw] embedded in a structure
 * byte-exact. Rather than rebuild it with losses (no tags, preferred encoding, RFC 8949 Section 4.1), a [CborRaw], and
 * every COSE structure that holds one, throws a [SerializationException] under a plain [Cbor], naming
 * [coseCompliantSerializer].
 *
 * **How it works:** kotlinx's [cbor] still does all the work (annotations, `ignoreUnknownKeys`, null handling,
 * polymorphism, inline classes). `StructuredCose` walks along in step and hands every serializer a decoder or encoder
 * of its own for the item at hand, through which [CborRaw.InlineSerializer] reads and writes the item's bytes.
 *
 * **What it guarantees:**
 * * Decoding: every [CborRaw] decoded with [CborRaw.InlineSerializer] is a byte-exact copy of its slice of the
 *   input, at any depth. Nothing decoded keeps a reference to the input array.
 * * Encoding: every [CborRaw] encoded with [CborRaw.InlineSerializer] is written back byte for byte, at any depth.
 *   Raw values are identified by their path from the root, never by their content, so encoding is deterministic.
 *   The result is either byte-exact or a [SerializationException], never something in between.
 *
 * **What it costs:** every decode parses the input twice, once to validate it and find the slices, and once with
 * [cbor]. The input itself is not copied; only the values that are kept are, each with exactly its own bytes. Output
 * that holds raw values is parsed once more, to splice them in.
 *
 * Indefinite-length input (RFC 8949 Section 3.2) decodes as with [cbor] alone, and a [CborRaw] slice keeps it as
 * received, also when it is encoded again. Everything else is encoded with definite lengths. Like [cbor], it rejects
 * an indefinite-length string without any chunk (`0x5FFF`, `0x7FFF`), which kotlinx cannot read, although
 * [CborRaw.deserialize] accepts it. Malformed input is rejected by [CborRaw.deserialize] before kotlinx sees it, so the
 * exception's message differs from kotlinx's (its type does not).
 *
 * **Upgrade kotlinx.serialization at your own risk.** `StructuredCose` delegates to kotlinx's decoder and encoder, so
 * every kotlinx upgrade risks a breaking change that must be reviewed by hand: a member that a new release adds is
 * forwarded to kotlinx and may silently bypass the wrapper. A JVM test pins the members of the delegated interfaces
 * and fails on an upgrade that changes them.
 *
 * SignumInternal on purpose: the public API is [coseCompliantSerializer], typed as a [BinaryFormat], so that this
 * implementation can be replaced (by kotlinx's own structured CBOR, once it ships) without breaking callers.
 */
@SignumInternals
class StructuredCose(
    /**
     * The kotlinx [Cbor] that does the actual decoding and encoding.
     *
     * **It cannot handle [CborRaw].** Used directly, it bypasses `StructuredCose`, so decoding or encoding a
     * [CborRaw], or a COSE structure that holds one, throws a [SerializationException]. Tests use it to check exactly
     * that.
     */
    val cbor: Cbor,
) : BinaryFormat {

    override val serializersModule: SerializersModule get() = cbor.serializersModule

    override fun <T> encodeToByteArray(serializer: SerializationStrategy<T>, value: T): ByteArray {
        val encoding = StructuredCoseEncoding(this)
        val output = cbor.encodeToByteArray(StructuredCoseSerializationTrampoline(serializer, emptyList(), encoding), value)
        return encoding.splice(output)
    }

    // The input is parsed in place: the views live only during this call, and whatever is kept is copied out of them.
    override fun <T> decodeFromByteArray(deserializer: DeserializationStrategy<T>, bytes: ByteArray): T =
        cbor.decodeFromByteArray(StructuredCoseTrampoline(deserializer, CborView.parse(bytes), this), bytes)

    /** Decodes the already validated item [root], without parsing it again for the slices. */
    internal fun <T> decodeFromView(deserializer: DeserializationStrategy<T>, root: CborView): T {
        val bytes = if (root.start == 0 && root.end == root.buffer.size) root.buffer else root.encoded()
        return cbor.decodeFromByteArray(StructuredCoseTrampoline(deserializer, root, this), bytes)
    }
}

/**
 * The decoder [StructuredCose] hands to every serializer. It is a [CborDecoder], so serializers that check for
 * `decoder is CborDecoder` keep working, and it additionally exposes the byte-exact [currentView] of the item about
 * to be decoded, tags included.
 *
 * **Using it:** a serializer that wants the raw item checks `decoder is StructuredCoseDecoder` and reads
 * [currentView], then still lets kotlinx consume the item (by decoding or skipping it as usual), so that kotlinx's read
 * position stays in step with the slices. Under any other decoder (e.g. a plain [Cbor]), there is no raw item to
 * take; [CborRaw] itself throws a [SerializationException] there. Nested content (e.g. a byte-string-wrapped structure) goes through
 * [format], so that raw values in it stay byte-exact as well.
 *
 * **Delegated and overridden:** everything is delegated to kotlinx's own decoder, except where kotlinx hands a child
 * serializer a decoder; there, the wrapper is passed on instead:
 * * `beginStructure` returns a composite decoder that resolves each element to its child slice, the way kotlinx
 *   matches them: by position in arrays, lists and polymorphic values, by entry in maps, and by key (name or
 *   `@CborLabel`) in classes. Its `decodeSerializableElement`, `decodeNullableSerializableElement` and
 *   `decodeInlineElement` pass the child serializer a `StructuredCoseDecoder` for that slice;
 * * `decodeInline` keeps [currentView], since an inline value is the same item;
 * * `decodeSerializableValue` and `decodeNullableSerializableValue`, because their default implementations call the
 *   serializer with `this`, which, delegated, would be kotlinx's decoder: the serializer would never see the wrapper.
 *
 * **Upgrade kotlinx.serialization at your own risk.** This decoder delegates to kotlinx, so every kotlinx upgrade risks
 * a breaking change that must be reviewed by hand: a member that a new release adds is forwarded to kotlinx, and if its
 * default implementation calls back into `this`, it silently bypasses the wrapper, and the child serializer no longer
 * gets its slice.
 */
internal interface StructuredCoseDecoder : CborDecoder {
    /**
     * The byte-exact slice of the item about to be decoded, tags and non-preferred encodings included, as a view into
     * the input. Reading it consumes nothing: a serializer that takes it must still let kotlinx consume the item,
     * otherwise kotlinx's read position and the slices drift apart. It is valid during this decode only: keep
     * [CborView.toCborRaw] instead, never the view (see [decodeCurrentView]).
     */
    val currentView: CborView

    /**
     * The [StructuredCose] this decoder belongs to. Decode nested content (e.g. the content of a byte-string-wrapped
     * structure) through it rather than through [cbor], so that [CborRaw] values in it stay byte-exact as well.
     */
    val format: StructuredCose
}

/**
 * Passes a [StructuredCoseDecoder] for [node] to [deserializer], wrapping whatever decoder kotlinx hands it.
 * Its [descriptor] is exactly the [deserializer]'s, so kotlinx treats it like the [deserializer] itself (e.g. its
 * `ByteArray` fast path, which compares descriptors, and nullability checks).
 */
internal class StructuredCoseTrampoline<T>(
    private val deserializer: DeserializationStrategy<T>,
    private val node: CborView,
    private val format: StructuredCose,
) : DeserializationStrategy<T> {
    override val descriptor: SerialDescriptor get() = deserializer.descriptor

    override fun deserialize(decoder: Decoder): T {
        val kx = decoder as? CborDecoder
            ?: throw SerializationException("StructuredCose expected a CborDecoder from kotlinx, got ${decoder::class}")
        return deserializer.deserialize(StructuredCoseDecoderImpl(kx, node, format))
    }
}

/**
 * [StructuredCoseDecoder] that delegates everything to kotlinx's decoder [kx] and passes the wrapper on wherever
 * kotlinx would hand a child serializer a decoder.
 *
 * Overridden, and why:
 * * [beginStructure]: wraps kotlinx's composite, which tracks the child slice per element;
 * * [decodeInline]: an inline value is the same item, so the wrapper keeps [currentView];
 * * [decodeSerializableValue], [decodeNullableSerializableValue]: their default implementations in [Decoder] call
 *   `deserializer.deserialize(this)`. Delegated, `this` would be [kx], so the serializer would never see the wrapper.
 *   They go through [StructuredCoseTrampoline] instead.
 * * [decodeLong]: kotlinx reads a CBOR unsigned integer of 2^63 or more as a negative [Long], so that `ULong` can take
 *   the bits back. Everywhere else that silently changes the value (a COSE algorithm of 2^64 - 7 would read as -7), so
 *   it checks [currentView] first, without consuming input, and rejects such integers unless this decoder reads a
 *   `ULong` ([unsigned]).
 * * [decodeInt], [decodeShort], [decodeByte]: kotlinx accepts the signed and the unsigned range for these, so that the
 *   unsigned types can take their bits back, and truncates, so 2^32 - 7 would read as -7 and 0xFFFF as -1. They check
 *   [currentView] against the signed range, unless this decoder reads an unsigned type ([unsigned]), for which
 *   kotlinx's own range check is right.
 *
 * Audit of the remaining members (kotlinx-serialization 1.13.0): every other member of [Decoder] and [CborDecoder]
 * (`cbor`, `serializersModule`, `decodeNotNullMark`, `decodeNull`, the other primitive reads, `decodeEnum`) is abstract in
 * the interface, so delegation calls kotlinx's own implementation, which never calls back into a decoder it was not
 * given. No other member has a default implementation. **Review this list on every kotlinx upgrade:** a new member
 * with a default implementation that calls back into `this` would run on [kx] and bypass the wrapper.
 * `StructuredCoseDelegationGuardTest` (JVM) fails when the members of the delegated interfaces change; then follow
 * `DEVELOPMENT.md`, "Upgrading kotlinx-serialization".
 */
internal class StructuredCoseDecoderImpl(
    private val kx: CborDecoder,
    override val currentView: CborView,
    override val format: StructuredCose,
    /** The unsigned type this decoder reads (an inline value), whose read kotlinx range-checks itself; `null` if none. */
    private val unsigned: Unsigned? = null,
) : StructuredCoseDecoder, CborDecoder by kx {

    override fun beginStructure(descriptor: SerialDescriptor): CompositeDecoder =
        StructuredCoseCompositeDecoder(kx.beginStructure(descriptor), currentView, format, descriptor)

    override fun decodeInline(descriptor: SerialDescriptor): Decoder =
        StructuredCoseDecoderImpl(kx.decodeInline(descriptor).asCborDecoder(), currentView, format, descriptor.unsigned)

    override fun <T> decodeSerializableValue(deserializer: DeserializationStrategy<T>): T =
        kx.decodeSerializableValue(StructuredCoseTrampoline(deserializer, currentView, format))

    override fun <T : Any> decodeNullableSerializableValue(deserializer: DeserializationStrategy<T?>): T? =
        kx.decodeNullableSerializableValue(StructuredCoseTrampoline(deserializer, currentView, format))

    override fun decodeLong(): Long {
        if (unsigned != Unsigned.U64) currentView.requireLongRange()
        return kx.decodeLong()
    }

    override fun decodeInt(): Int {
        if (unsigned == null) currentView.requireIntegerIn(INT_RANGE)
        return kx.decodeInt()
    }

    override fun decodeShort(): Short {
        if (unsigned == null) currentView.requireIntegerIn(SHORT_RANGE)
        return kx.decodeShort()
    }

    override fun decodeByte(): Byte {
        if (unsigned == null) currentView.requireIntegerIn(BYTE_RANGE)
        return kx.decodeByte()
    }

    /** Consumes the current integer item, whatever its value. */
    internal fun skipInteger() {
        val _ = kx.decodeLong()
    }
}

/**
 * The unsigned integer types, which kotlinx decodes through the signed read of their width. kotlinx accepts both the
 * signed and the unsigned range there (old kotlinx versions wrote unsigned values in their signed encoding).
 */
internal enum class Unsigned(val serialName: String) {
    U8(UByte.serializer().descriptor.serialName),
    U16(UShort.serializer().descriptor.serialName),
    U32(UInt.serializer().descriptor.serialName),
    U64(ULong.serializer().descriptor.serialName),
}

private val INT_RANGE = Int.MIN_VALUE.toLong()..Int.MAX_VALUE.toLong()
private val SHORT_RANGE = Short.MIN_VALUE.toLong()..Short.MAX_VALUE.toLong()
private val BYTE_RANGE = Byte.MIN_VALUE.toLong()..Byte.MAX_VALUE.toLong()

/** The unsigned type this inline descriptor stands for, or `null`. */
private val SerialDescriptor.unsigned: Unsigned?
    get() = if (!isInline) null else Unsigned.entries.firstOrNull { it.serialName == serialName }

/**
 * Wraps kotlinx's composite decoder [kxComposite] for the structure [node] (decoded with [structureDescriptor]) and
 * resolves each element index to its child slice, so that child serializers again receive a
 * [StructuredCoseDecoder].
 *
 * Index matching follows kotlinx's `CborReader.beginStructure` dispatch:
 * * `@CborArray` classes, [StructureKind.LIST] and [PolymorphicKind]: by position, item `index`;
 * * [StructureKind.MAP]: entry `index / 2`, its key for even, its value for odd indices;
 * * any other kind (a class or object, encoded as a map): by key. An entry matches element `index` if its
 *   (untagged) key is an integer equal to the element's [CborLabel], or, for an element without a label, a text
 *   string equal to the element name. kotlinx also matches a labelled element by its name, so a text key could
 *   override what its label said (COSE treats `16` and `"typ"` as different labels, RFC 9052 Section 3.1); such an
 *   entry matches nothing here, and decoding fails. kotlinx skips unknown keys internally, so a cursor moves past each
 *   matched entry and the next match is searched from there. An element that kotlinx returns twice (two keys of one
 *   element) fails decoding instead of letting the last one win.
 *
 * Anything that does not resolve throws a [SerializationException].
 *
 * Overridden, and why:
 * * [decodeElementIndex]: delegates, then records the child slice of the returned index (class maps only; the
 *   positional kinds resolve from the index directly);
 * * [decodeSerializableElement], [decodeNullableSerializableElement]: delegate with a [StructuredCoseTrampoline] for
 *   the child slice, so that the child serializer receives a [StructuredCoseDecoder];
 * * [decodeInlineElement]: wraps kotlinx's decoder for the child slice.
 * * [decodeLongElement], [decodeIntElement], [decodeShortElement], [decodeByteElement]: check the child slice first, as
 *   the reads of [StructuredCoseDecoderImpl] do, then delegate.
 *
 * Audit of the remaining members (kotlinx-serialization 1.13.0): [CompositeDecoder] has default implementations
 * only for `decodeSequentially` (returns `false`) and `decodeCollectionSize` (returns `-1`). Neither calls back into
 * `this`, and kotlinx's composite overrides them anyway, which delegation forwards to. `endStructure`,
 * `serializersModule` and the other primitive `decode*Element` reads are abstract and delegated; they consume a primitive
 * item without involving a child serializer. **Review this list on every kotlinx upgrade.**
 * `StructuredCoseDelegationGuardTest` (JVM) fails when the members of the delegated interfaces change; then follow
 * `DEVELOPMENT.md`, "Upgrading kotlinx-serialization".
 */
internal class StructuredCoseCompositeDecoder(
    private val kxComposite: CompositeDecoder,
    private val node: CborView,
    private val format: StructuredCose,
    structureDescriptor: SerialDescriptor,
) : CompositeDecoder by kxComposite {

    private val matching = structureDescriptor.childMatching()

    private val items: List<CborView> by lazy { node.items() }
    private val entries: List<Pair<CborView, CborView>> by lazy { node.entries() }

    /** Class maps: the next entry to search from. */
    private var cursor = 0

    /** Class maps: the element indices already returned, so that no element is decoded twice. */
    private val returned = if (matching == Matching.CLASS_KEYS) BooleanArray(structureDescriptor.elementsCount) else null

    /** Class maps: the element index last returned by [decodeElementIndex] and its value slice. */
    private var matchedIndex = -1
    private var matchedValue: CborView? = null

    override fun decodeElementIndex(descriptor: SerialDescriptor): Int {
        val index = kxComposite.decodeElementIndex(descriptor)
        if (index >= 0 && matching == Matching.CLASS_KEYS) {
            if (returned!![index]) throw SerializationException(
                "StructuredCose found element $index (${descriptor.getElementName(index)}) of ${descriptor.serialName} twice"
            )
            returned[index] = true
            val position = (cursor until entries.size).firstOrNull { keyMatches(entries[it].first, descriptor, index) }
                ?: throw SerializationException(
                    "StructuredCose found no map entry for element $index (${descriptor.getElementName(index)}) " +
                        "of ${descriptor.serialName}"
                )
            cursor = position + 1
            matchedIndex = index
            matchedValue = entries[position].second
        }
        return index
    }

    private fun keyMatches(key: CborView, descriptor: SerialDescriptor, index: Int): Boolean = when (key.type) {
        CborRaw.Type.TEXT_STRING -> descriptor.cborLabel(index) == null && key.text() == descriptor.getElementName(index)
        CborRaw.Type.UNSIGNED_INT, CborRaw.Type.NEGATIVE_INT -> {
            val label = descriptor.cborLabel(index)
            label != null && key.longOrNull() == label
        }

        else -> false
    }

    private fun child(descriptor: SerialDescriptor, index: Int): CborView = when (matching) {
        Matching.POSITION -> items.getOrNull(index)
            ?: throw SerializationException(
                "StructuredCose found no item $index in ${descriptor.serialName} (${items.size} items)"
            )

        Matching.MAP_ENTRIES -> entries.getOrNull(index / 2)?.let { if (index % 2 == 0) it.first else it.second }
            ?: throw SerializationException(
                "StructuredCose found no entry ${index / 2} in ${descriptor.serialName} (${entries.size} entries)"
            )

        Matching.CLASS_KEYS -> matchedValue?.takeIf { matchedIndex == index }
            ?: throw SerializationException(
                "StructuredCose cannot resolve element $index of ${descriptor.serialName}: " +
                    "it was not the last index returned by decodeElementIndex"
            )
    }

    override fun <T> decodeSerializableElement(
        descriptor: SerialDescriptor,
        index: Int,
        deserializer: DeserializationStrategy<T>,
        previousValue: T?,
    ): T = kxComposite.decodeSerializableElement(
        descriptor, index, StructuredCoseTrampoline(deserializer, child(descriptor, index), format), previousValue
    )

    override fun <T : Any> decodeNullableSerializableElement(
        descriptor: SerialDescriptor,
        index: Int,
        deserializer: DeserializationStrategy<T?>,
        previousValue: T?,
    ): T? = kxComposite.decodeNullableSerializableElement(
        descriptor, index, StructuredCoseTrampoline(deserializer, child(descriptor, index), format), previousValue
    )

    override fun decodeInlineElement(descriptor: SerialDescriptor, index: Int): Decoder =
        StructuredCoseDecoderImpl(
            kxComposite.decodeInlineElement(descriptor, index).asCborDecoder(), child(descriptor, index), format,
            descriptor.getElementDescriptor(index).unsigned,
        )

    override fun decodeLongElement(descriptor: SerialDescriptor, index: Int): Long {
        child(descriptor, index).requireLongRange()
        return kxComposite.decodeLongElement(descriptor, index)
    }

    override fun decodeIntElement(descriptor: SerialDescriptor, index: Int): Int {
        child(descriptor, index).requireIntegerIn(INT_RANGE)
        return kxComposite.decodeIntElement(descriptor, index)
    }

    override fun decodeShortElement(descriptor: SerialDescriptor, index: Int): Short {
        child(descriptor, index).requireIntegerIn(SHORT_RANGE)
        return kxComposite.decodeShortElement(descriptor, index)
    }

    override fun decodeByteElement(descriptor: SerialDescriptor, index: Int): Byte {
        child(descriptor, index).requireIntegerIn(BYTE_RANGE)
        return kxComposite.decodeByteElement(descriptor, index)
    }
}

/**
 * The encoder [StructuredCose] hands to every serializer. It is a [CborEncoder], so serializers that check for
 * `encoder is CborEncoder` keep working, and it additionally offers [encodeRaw].
 *
 * **Using it:** a serializer that holds a raw item checks `encoder is StructuredCoseEncoder` and calls [encodeRaw]
 * instead of writing the item itself. kotlinx writes a stand-in at that position; once kotlinx has written the whole
 * output, the splice replaces the stand-in with the raw value's exact bytes. Under any other encoder, there is no way
 * to write raw bytes; [CborRaw.InlineSerializer] throws a [SerializationException] there. Nested content (e.g. a
 * byte-string-wrapped structure) goes through [format], so that raw values in it stay byte-exact as well.
 *
 * **Delegated and overridden:** everything is delegated to kotlinx's own encoder, except where kotlinx hands a child
 * serializer an encoder; there, the wrapper is passed on instead:
 * * `beginStructure` and `beginCollection` return a composite encoder that counts every child it writes, since
 *   kotlinx writes exactly one child per `encode*Element` call, in call order; child `n` gets a `StructuredCoseEncoder`
 *   at its position. `beginCollection` also because its default implementation calls `beginStructure` on `this`;
 * * `encodeInline` keeps the position, since an inline value is the same item;
 * * `encodeSerializableValue` and `encodeNullableSerializableValue`, because their default implementations call the
 *   serializer with `this`, which, delegated, would be kotlinx's encoder: the serializer would never see the wrapper.
 *
 * Before splicing, the item at a raw value's path must be the stand-in, after the value tags kotlinx wrote there.
 * Anything else throws a [SerializationException] instead of producing wrong bytes. The value tags stay in front of
 * the raw value, unless it carries them already.
 *
 * **Upgrade kotlinx.serialization at your own risk.** This encoder delegates to kotlinx, so every kotlinx upgrade risks
 * a breaking change that must be reviewed by hand: a member that a new release adds is forwarded to kotlinx. One whose
 * default implementation calls back into `this` silently bypasses the wrapper; a new `encode*Element` member is not
 * counted and shifts every later position in its structure, which the stand-in check above turns into a failure
 * unless the shifted position happens to hold a stand-in as well. The guard test catches such members on upgrade.
 */
internal interface StructuredCoseEncoder : CborEncoder {
    /**
     * Writes [raw] as the item at this encoder's position, byte for byte, tags and non-preferred encodings included.
     * kotlinx writes a stand-in now; the splice replaces it with [raw]'s bytes after kotlinx has written the output.
     *
     * Value tags kotlinx writes at this position (from `@ValueTags` on the enclosing element) are written in front of
     * [raw], unless they are a prefix of [CborRaw.tags] already, as they are for every value decoded there. So a
     * `@ValueTags(18u)` field holds a `COSE_Sign1` tagged once, whether it was received tagged or not.
     * Call it at most once per position; a second call throws a [SerializationException].
     */
    fun encodeRaw(raw: CborRaw)

    /**
     * The [StructuredCose] this encoder belongs to. Encode nested content (e.g. a byte-string-wrapped structure)
     * through it rather than through [cbor], so that [CborRaw] values in it stay byte-exact as well.
     */
    val format: StructuredCose
}

/**
 * What one [StructuredCose.encodeToByteArray] call records while kotlinx writes, and the splice afterwards. Paths are
 * lists of child positions from the root: position `n` is the `n`-th `encode*Element` call on the composite at the
 * parent path, which is the `n`-th child kotlinx writes for that structure.
 */
internal class StructuredCoseEncoding(val format: StructuredCose) {
    private val raws = LinkedHashMap<List<Int>, CborRaw>()
    private val structures = HashMap<List<Int>, Matching>()

    fun recordRaw(path: List<Int>, raw: CborRaw) {
        if (raws.put(path, raw) != null) throw SerializationException("StructuredCose got two raw values at path $path")
    }

    fun recordStructure(path: List<Int>, matching: Matching) {
        structures[path] = matching
    }

    /** Replaces the stand-in at every recorded path in kotlinx's [output] with the raw value's bytes. */
    fun splice(output: ByteArray): ByteArray {
        if (raws.isEmpty()) return output
        raws[emptyList()]?.let { return it.encoded }
        // stand-ins for raw map keys are equal to each other, so the keys are not checked here
        val root = CborView.parse(output, checkKeys = false)
        val children = ChildCache()
        val spans = raws.map { (path, raw) ->
            val standIn = resolve(root, path, children)
            // kotlinx wrote null ({} where the element is a class), after the field's value tags
            val untaggedStandIn = standIn.untagged
            val isStandIn = untaggedStandIn.isNull ||
                    (untaggedStandIn.type == CborRaw.Type.MAP && untaggedStandIn.entries().isEmpty())
            if (!isStandIn)
                throw SerializationException("StructuredCose cannot splice the raw value at path $path: found $standIn")
            // The field's value tags are written, unless the raw value already carries them, as one decoded from
            // such a field does
            val carriesTags = raw.tags.take(standIn.tags.size) == standIn.tags
            standIn to if (carriesTags) raw.encoded
            else output.copyOfRange(standIn.start, untaggedStandIn.start) + raw.encoded
        }.sortedBy { it.first.start }
        val size = output.size + spans.sumOf { (standIn, bytes) -> bytes.size - (standIn.end - standIn.start) }
        val result = ByteArray(size)
        var read = 0
        var written = 0
        for ((standIn, bytes) in spans) {
            val _ = output.copyInto(result, written, read, standIn.start)
            written += standIn.start - read
            val _ = bytes.copyInto(result, written)
            written += bytes.size
            read = standIn.end
        }
        val _ = output.copyInto(result, written, read, output.size)
        return result
    }

    /**
     * The items and entries of the nodes [splice] passes through, each read once: reading them scans the node's whole
     * content, so reading them again for every raw value among many siblings would take quadratic time.
     */
    private class ChildCache {
        private val items = HashMap<Int, List<CborView>>()
        private val entries = HashMap<Int, List<Pair<CborView, CborView>>>()
        fun items(node: CborView) = items.getOrPut(node.start) { node.items() }
        fun entries(node: CborView) = entries.getOrPut(node.start) { node.entries() }
    }

    private fun resolve(root: CborView, path: List<Int>, children: ChildCache): CborView = path.indices.fold(root) { node, depth ->
        val n = path[depth]
        val child = when (structures[path.take(depth)]) {
            Matching.POSITION -> children.items(node).getOrNull(n)
            Matching.MAP_ENTRIES -> children.entries(node).getOrNull(n / 2)?.let { if (n % 2 == 0) it.first else it.second }
            Matching.CLASS_KEYS -> children.entries(node).getOrNull(n)?.second
            null -> null
        }
        child ?: throw SerializationException("StructuredCose cannot splice the raw value at path $path")
    }
}

/**
 * Passes a [StructuredCoseEncoder] at [path] to [serializer], wrapping whatever encoder kotlinx hands it. Its
 * [descriptor] is exactly the [serializer]'s, so kotlinx treats it like the [serializer] itself (e.g. its `ByteArray`
 * fast path and its byte-string and nullability checks).
 */
internal class StructuredCoseSerializationTrampoline<T>(
    private val serializer: SerializationStrategy<T>,
    private val path: List<Int>,
    private val encoding: StructuredCoseEncoding,
) : SerializationStrategy<T> {
    override val descriptor: SerialDescriptor get() = serializer.descriptor

    override fun serialize(encoder: Encoder, value: T) =
        serializer.serialize(StructuredCoseEncoderImpl(encoder.asCborEncoder(), path, encoding), value)
}

/**
 * [StructuredCoseEncoder] at [path] that delegates everything to kotlinx's encoder [kx] and passes the wrapper on
 * wherever kotlinx would hand a child serializer an encoder.
 *
 * Overridden, and why:
 * * [encodeRaw]: records `(path, raw)` and writes the stand-in `encodeNull()` through kotlinx (kotlinx writes `{}`
 *   instead when the enclosing element is a class; only the position matters, never the content);
 * * [beginStructure], [beginCollection]: wrap kotlinx's composite in a [StructuredCoseCompositeEncoder] at the same
 *   path, which counts the children. [beginCollection] also because its default implementation in [Encoder] calls
 *   `beginStructure` on `this`, which delegated would be [kx];
 * * [encodeInline]: an inline value is the same item, so the wrapper keeps the path;
 * * [encodeSerializableValue], [encodeNullableSerializableValue]: their default implementations in [Encoder] call
 *   `serializer.serialize(this, …)` (and `encodeSerializableValue`/`encodeNull`/`encodeNotNullMark` on `this`).
 *   Delegated, `this` would be [kx], so the serializer would never see the wrapper. They go through
 *   [StructuredCoseSerializationTrampoline] instead, at the same path.
 *
 * Audit of the remaining members (kotlinx-serialization 1.13.0): the only other member of [Encoder] with a default
 * implementation is `encodeNotNullMark`, which is empty. Everything else in [Encoder] and [CborEncoder] (`cbor`,
 * `serializersModule`, `encodeNull`, the primitive writes, `encodeEnum`) is abstract, so delegation calls kotlinx's
 * own implementation, which writes one primitive item and never hands out an encoder. **Review this list on every
 * kotlinx upgrade:** a new member with a default implementation that calls back into `this` would run on [kx] and
 * bypass the wrapper.
 * `StructuredCoseDelegationGuardTest` (JVM) fails when the members of the delegated interfaces change; then follow
 * `DEVELOPMENT.md`, "Upgrading kotlinx-serialization".
 */
internal class StructuredCoseEncoderImpl(
    private val kx: CborEncoder,
    private val path: List<Int>,
    private val encoding: StructuredCoseEncoding,
) : StructuredCoseEncoder, CborEncoder by kx {

    override val format: StructuredCose get() = encoding.format

    override fun encodeRaw(raw: CborRaw) {
        encoding.recordRaw(path, raw)
        kx.encodeNull()
    }

    override fun beginStructure(descriptor: SerialDescriptor): CompositeEncoder =
        StructuredCoseCompositeEncoder(kx.beginStructure(descriptor), path, encoding, descriptor)

    override fun beginCollection(descriptor: SerialDescriptor, collectionSize: Int): CompositeEncoder =
        StructuredCoseCompositeEncoder(kx.beginCollection(descriptor, collectionSize), path, encoding, descriptor)

    override fun encodeInline(descriptor: SerialDescriptor): Encoder =
        StructuredCoseEncoderImpl(kx.encodeInline(descriptor).asCborEncoder(), path, encoding)

    override fun <T> encodeSerializableValue(serializer: SerializationStrategy<T>, value: T) =
        kx.encodeSerializableValue(StructuredCoseSerializationTrampoline(serializer, path, encoding), value)

    override fun <T : Any> encodeNullableSerializableValue(serializer: SerializationStrategy<T>, value: T?) =
        kx.encodeNullableSerializableValue(StructuredCoseSerializationTrampoline(serializer, path, encoding), value)
}

/**
 * Wraps kotlinx's composite encoder [kxComposite] for the structure at [path] (encoded with [structureDescriptor]),
 * counts its children and records the structure at [endStructure].
 *
 * kotlinx writes exactly one child per `encode*Element` call, in call order, so **every** such call is counted: the
 * `n`-th call is child `n`, and a child serializer receives a [StructuredCoseEncoder] at `path + n`.
 *
 * Overridden, and why:
 * * the nine primitive `encode*Element` members: count, then delegate (each writes one child);
 * * [encodeSerializableElement], [encodeNullableSerializableElement]: count, then delegate with a
 *   [StructuredCoseSerializationTrampoline] at `path + n`, so the child serializer receives a [StructuredCoseEncoder];
 * * [encodeInlineElement]: count, then wrap kotlinx's encoder at `path + n` (the inline value is child `n`);
 * * [endStructure]: delegates, then records the structure: descriptor, child count and, for class maps, the element
 *   index of each counted call. The splice checks the output against this record.
 *
 * Audit of the remaining members (kotlinx-serialization 1.13.0): [CompositeEncoder] has a default implementation only
 * for `shouldEncodeElementDefault` (returns `true`), which does not call back into `this`; kotlinx's composite
 * overrides it anyway (it returns `encodeDefaults`), and delegation forwards to that. `serializersModule` is abstract
 * and delegated. **Review this list on every kotlinx upgrade:** a new `encode*Element` member would not be counted
 * and shift every later position in its structure; the child-count check in the splice then fails closed.
 * `StructuredCoseDelegationGuardTest` (JVM) fails when the members of the delegated interfaces change; then follow
 * `DEVELOPMENT.md`, "Upgrading kotlinx-serialization".
 */
internal class StructuredCoseCompositeEncoder(
    private val kxComposite: CompositeEncoder,
    private val path: List<Int>,
    private val encoding: StructuredCoseEncoding,
    private val structureDescriptor: SerialDescriptor,
) : CompositeEncoder by kxComposite {

    private val matching = structureDescriptor.childMatching()

    /** Children counted so far; the next child's position. */
    private var count = 0

    override fun encodeBooleanElement(descriptor: SerialDescriptor, index: Int, value: Boolean) {
        count++
        kxComposite.encodeBooleanElement(descriptor, index, value)
    }

    override fun encodeByteElement(descriptor: SerialDescriptor, index: Int, value: Byte) {
        count++
        kxComposite.encodeByteElement(descriptor, index, value)
    }

    override fun encodeShortElement(descriptor: SerialDescriptor, index: Int, value: Short) {
        count++
        kxComposite.encodeShortElement(descriptor, index, value)
    }

    override fun encodeCharElement(descriptor: SerialDescriptor, index: Int, value: Char) {
        count++
        kxComposite.encodeCharElement(descriptor, index, value)
    }

    override fun encodeIntElement(descriptor: SerialDescriptor, index: Int, value: Int) {
        count++
        kxComposite.encodeIntElement(descriptor, index, value)
    }

    override fun encodeLongElement(descriptor: SerialDescriptor, index: Int, value: Long) {
        count++
        kxComposite.encodeLongElement(descriptor, index, value)
    }

    override fun encodeFloatElement(descriptor: SerialDescriptor, index: Int, value: Float) {
        count++
        kxComposite.encodeFloatElement(descriptor, index, value)
    }

    override fun encodeDoubleElement(descriptor: SerialDescriptor, index: Int, value: Double) {
        count++
        kxComposite.encodeDoubleElement(descriptor, index, value)
    }

    override fun encodeStringElement(descriptor: SerialDescriptor, index: Int, value: String) {
        count++
        kxComposite.encodeStringElement(descriptor, index, value)
    }

    override fun encodeInlineElement(descriptor: SerialDescriptor, index: Int): Encoder {
        val n = count++
        val kxInline = kxComposite.encodeInlineElement(descriptor, index)
        return StructuredCoseEncoderImpl(kxInline.asCborEncoder(), path + n, encoding)
    }

    override fun <T> encodeSerializableElement(
        descriptor: SerialDescriptor,
        index: Int,
        serializer: SerializationStrategy<T>,
        value: T,
    ) {
        val n = count++
        kxComposite.encodeSerializableElement(
            descriptor, index,
            StructuredCoseSerializationTrampoline(serializer, path + n, encoding),
            value
        )
    }

    override fun <T : Any> encodeNullableSerializableElement(
        descriptor: SerialDescriptor,
        index: Int,
        serializer: SerializationStrategy<T>,
        value: T?,
    ) {
        val n = count++
        kxComposite.encodeNullableSerializableElement(
            descriptor, index,
            StructuredCoseSerializationTrampoline(serializer, path + n, encoding),
            value
        )
    }

    override fun endStructure(descriptor: SerialDescriptor) {
        kxComposite.endStructure(descriptor)
        encoding.recordStructure(path, matching)
    }
}

/** How the children of a structure map to the items of its CBOR encoding, following kotlinx's dispatch on the kind. */
internal enum class Matching {
    /** `@CborArray` classes, [StructureKind.LIST] and [PolymorphicKind]: an array, child `n` is item `n`. */
    POSITION,

    /** [StructureKind.MAP]: a map, child `n` is entry `n / 2`, its key for even, its value for odd `n`. */
    MAP_ENTRIES,

    /** Any other kind (a class or object): a map with one entry per element. */
    CLASS_KEYS,
}

/** The [Matching] kotlinx-serialization-cbor uses for a structure with this descriptor. */
private fun SerialDescriptor.childMatching(): Matching = when {
    annotations.any { it is CborArray } -> Matching.POSITION
    kind == StructureKind.LIST || kind is PolymorphicKind -> Matching.POSITION
    kind == StructureKind.MAP -> Matching.MAP_ENTRIES
    else -> Matching.CLASS_KEYS
}

private fun Decoder.asCborDecoder(): CborDecoder = this as? CborDecoder
    ?: throw SerializationException("StructuredCose expected a CborDecoder from kotlinx, got ${this::class}")

private fun Encoder.asCborEncoder(): CborEncoder = this as? CborEncoder
    ?: throw SerializationException("StructuredCose expected a CborEncoder from kotlinx, got ${this::class}")

/**
 * Throws a [SerializationException] if this item is an integer beyond the [Long] range. Reads only the already parsed
 * head; other item types are left to kotlinx to reject.
 */
private fun CborView.requireLongRange() {
    if (type == CborRaw.Type.UNSIGNED_INT || type == CborRaw.Type.NEGATIVE_INT) {
        val _ = long()
    }
}

/**
 * Throws a [SerializationException] if this item is an integer outside [range]. Other item types are left to kotlinx
 * to reject.
 */
private fun CborView.requireIntegerIn(range: LongRange) {
    if (type == CborRaw.Type.UNSIGNED_INT || type == CborRaw.Type.NEGATIVE_INT) {
        val value = long()
        if (value !in range) throw SerializationException("CBOR integer $value is outside $range")
    }
}

/** The value of an integer item, or `null` if it is no integer or does not fit into a [Long]. */
private fun CborView.longOrNull(): Long? = try {
    long()
} catch (_: SerializationException) {
    null
}

/** The element's [CborLabel], if it has one. */
private fun SerialDescriptor.cborLabel(index: Int): Long? =
    getElementAnnotations(index).firstNotNullOfOrNull { it as? CborLabel }?.label

/**
 * Consumes the current item through the [StructuredCoseDecoder] it is handed, without building anything. The read is
 * directed by the type of [StructuredCoseDecoder.currentView]; arrays and maps go through kotlinx's list and map
 * serializers of this serializer, so their children are consumed the same way. kotlinx still verifies `@ValueTags` on
 * the first read. Byte strings are read as such because [coseCompliantSerializer] sets `alwaysUseByteString`.
 *
 * kotlinx cannot consume `undefined` or other simple values, so those throw.
 *
 * This recurses through kotlinx once per nesting level. [CborRawParser.MAX_DEPTH] levels can therefore overflow small
 * thread stacks (512 KB on Apple dispatch threads); [coseCompliantSerializer]'s KDoc names the depth we test.
 */
internal object CborRawSkipSerializer : KSerializer<Unit> {
    override val descriptor: SerialDescriptor get() = cborRawInlineDescriptor

    override fun serialize(encoder: Encoder, value: Unit) =
        throw SerializationException("CborRawSkipSerializer only decodes")

    override fun deserialize(decoder: Decoder) {
        val structured = decoder as? StructuredCoseDecoder
            ?: throw SerializationException("CborRawSkipSerializer needs a StructuredCoseDecoder")
        when (structured.currentView.type) {
            CborRaw.Type.UNSIGNED_INT, CborRaw.Type.NEGATIVE_INT ->
                (structured as? StructuredCoseDecoderImpl)?.skipInteger()
                    ?: throw SerializationException("CborRawSkipSerializer needs StructuredCose's own decoder")

            CborRaw.Type.BYTE_STRING -> {
                val _ = structured.decodeSerializableValue(ByteArraySerializer())
            }

            CborRaw.Type.TEXT_STRING -> {
                val _ = structured.decodeString()
            }

            CborRaw.Type.FALSE, CborRaw.Type.TRUE -> {
                val _ = structured.decodeBoolean()
            }

            CborRaw.Type.NULL -> {
                val _ = structured.decodeNull()
            }

            CborRaw.Type.FLOAT -> {
                val _ = structured.decodeDouble()
            }

            CborRaw.Type.ARRAY -> {
                val _ = structured.decodeSerializableValue(ListSerializer(this))
            }

            CborRaw.Type.MAP -> {
                val _ = structured.decodeSerializableValue(MapSerializer(this, this))
            }

            CborRaw.Type.UNDEFINED, CborRaw.Type.SIMPLE ->
                throw SerializationException("Cannot decode CBOR ${structured.currentView.type} through kotlinx")
        }
    }
}

/**
 * Takes the [StructuredCoseDecoder.currentView] of this decoder, then lets kotlinx consume the item, so that its read
 * position stays in step with the slices. The view is valid during this decode only: keep a [CborView.toCborRaw] or
 * values copied out of it, never the view.
 * @throws SerializationException if this is no [StructuredCoseDecoder]
 */
internal fun Decoder.decodeCurrentView(): CborView {
    if (this !is StructuredCoseDecoder) throw needsStructuredCose()
    val view = currentView
    decodeSerializableValue(CborRawSkipSerializer)
    return view
}
