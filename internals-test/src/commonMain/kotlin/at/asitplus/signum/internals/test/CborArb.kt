package at.asitplus.signum.internals.test

import io.kotest.property.Arb
import io.kotest.property.arbitrary.arbitrary
import kotlin.random.Random

/**
 * Arbitrary well-formed CBOR data items ([RFC 8949](https://www.rfc-editor.org/rfc/rfc8949.html)): each value is the
 * complete encoding of exactly one item, with definite lengths only and no trailing bytes.
 *
 * Covered: unsigned and negative integers over the full 64-bit argument range, byte strings, text strings (valid
 * UTF-8, up to four-byte sequences), arrays, maps with distinct keys (RFC 8949, Section 5.6; an integer, text string
 * or byte string derived from the entry's position), tags (single and nested),
 * `false`, `true`, `null`, and half-, single- and double-precision floats with arbitrary bit patterns. Every head
 * (integer value, length, count or tag number) is written in its preferred (shortest) form or, one time in four, in a
 * longer non-preferred form.
 *
 * Excluded: indefinite lengths (see [cborIndefiniteLengthVariant] for those), `undefined` and all other simple values,
 * since kotlinx-serialization-cbor cannot consume them.
 *
 * Map keys are not class element names, so use these only as the value of a raw CBOR field, never as a class map.
 *
 * @param maxDepth how deeply arrays, maps and tags nest (at depth 0 an item is a scalar), at most 4
 * @param maxCount maximum number of items of an array, and of entries of a map
 * @param maxLength maximum length of a byte string in bytes, and of a text string in code points
 */
fun Arb.Companion.cborDataItem(maxDepth: Int = 4, maxCount: Int = 3, maxLength: Int = 12): Arb<ByteArray> {
    require(maxDepth in 0..4) { "maxDepth must be in 0..4, but is $maxDepth" }
    require(maxCount >= 0) { "maxCount must not be negative, but is $maxCount" }
    require(maxLength >= 0) { "maxLength must not be negative, but is $maxLength" }
    return arbitrary(cborEdgeCases.map { it.hexToByteArray() }) { source ->
        CborItemWriter(source.random, maxCount, maxLength).apply { item(maxDepth) }.toByteArray()
    }
}

/**
 * One CBOR data item in two encodings of the same value: [definite] uses definite lengths only (as
 * [cborDataItem] generates it), [indefinite] is the same item with some of its byte strings, text strings, arrays and
 * maps re-encoded with indefinite lengths (RFC 8949, Section 3.2). Everything else, heads included, is copied as is.
 */
class CborIndefiniteLengthVariant(val definite: ByteArray, val indefinite: ByteArray) {
    override fun toString(): String =
        "CborIndefiniteLengthVariant(definite=${definite.toHexString()}, indefinite=${indefinite.toHexString()})"
}

/**
 * Arbitrary well-formed CBOR data items as in [cborDataItem], each together with a random re-encoding that uses
 * indefinite lengths ([CborIndefiniteLengthVariant]).
 *
 * Each byte string, text string, array and map becomes indefinite-length with probability one half, at any depth.
 * A string is split into random chunks, each a definite-length string of the same major type in preferred encoding;
 * empty chunks occur, and so does an empty string without any chunk (unless [chunklessStrings] is `false`). Text
 * strings are split between code points only, since each chunk must be valid UTF-8 on its own (RFC 8949,
 * Section 3.2.3).
 *
 * @param chunklessStrings whether an empty string may be written without any chunk (`0x5FFF`, `0x7FFF`), which is
 * well-formed, but which kotlinx-serialization-cbor cannot decode
 * @param maxDepth how deeply arrays, maps and tags nest (at depth 0 an item is a scalar), at most 4
 * @param maxCount maximum number of items of an array, and of entries of a map
 * @param maxLength maximum length of a byte string in bytes, and of a text string in code points
 */
fun Arb.Companion.cborIndefiniteLengthVariant(
    chunklessStrings: Boolean = true,
    maxDepth: Int = 4,
    maxCount: Int = 3,
    maxLength: Int = 12,
): Arb<CborIndefiniteLengthVariant> {
    require(maxDepth in 0..4) { "maxDepth must be in 0..4, but is $maxDepth" }
    require(maxCount >= 0) { "maxCount must not be negative, but is $maxCount" }
    require(maxLength >= 0) { "maxLength must not be negative, but is $maxLength" }
    val edgeCases = cborIndefiniteLengthEdgeCases
        .filter { (_, indefinite) -> chunklessStrings || indefinite !in chunklessEdgeCases }
        .map { (definite, indefinite) -> CborIndefiniteLengthVariant(definite.hexToByteArray(), indefinite.hexToByteArray()) }
    return arbitrary(edgeCases) { source ->
        val definite = CborItemWriter(source.random, maxCount, maxLength).apply { item(maxDepth) }.toByteArray()
        CborIndefiniteLengthVariant(definite, IndefiniteLengthRewriter(source.random, definite, chunklessStrings).rewrite())
    }
}

/**
 * This definite-length data item re-encoded with random indefinite lengths, exactly as [cborIndefiniteLengthVariant]
 * re-encodes its random items: for an item built by hand, such as a signed COSE message.
 *
 * @param chunklessStrings whether an empty string may be written without any chunk (`0x5FFF`, `0x7FFF`), which is
 * well-formed, but which kotlinx-serialization-cbor cannot decode
 */
fun ByteArray.withRandomIndefiniteLengths(random: Random, chunklessStrings: Boolean = true): ByteArray =
    IndefiniteLengthRewriter(random, this, chunklessStrings).rewrite()

/** The edge cases of [cborIndefiniteLengthVariant] that are strings without any chunk. */
private val chunklessEdgeCases = setOf("5fff", "7fff")

/** Definite form to indefinite-length form, in hex. */
private val cborIndefiniteLengthEdgeCases = listOf(
    "40" to "5fff", // h'' as (_ )
    "40" to "5f40ff", // h'' as (_ h'')
    "60" to "7fff", // "" as (_ )
    "80" to "9fff", // [] as [_ ]
    "a0" to "bfff", // {} as {_ }
    "43010203" to "5f410142020340ff", // h'010203' as (_ h'01', h'0203', h'')
    "63e282ac" to "7f63e282acff", // "€" as (_ "€")
    "6461e282ac" to "7f616163e282acff", // "a€" as (_ "a", "€")
    "c183010203" to "c19f010203ff", // 1([1, 2, 3]) as 1([_ 1, 2, 3])
    "a1018102" to "bf019f02ffff", // {1: [2]} as {_ 1: [_ 2]}
    "8181818100" to "9f819f8100ffff", // [[[[0]]]] as [_ [[_ [0]]]]
)

/** Re-encodes the definite-length item [input] with random indefinite lengths, see [cborIndefiniteLengthVariant]. */
private class IndefiniteLengthRewriter(
    private val random: Random,
    private val input: ByteArray,
    private val chunklessStrings: Boolean,
) {
    private val output = ArrayList<Byte>()
    private var pos = 0

    fun rewrite(): ByteArray {
        item()
        check(pos == input.size) { "trailing bytes after the item" }
        return output.toByteArray()
    }

    private fun byteAt(index: Int): Int = input[index].toInt() and 0xFF

    private fun item() {
        val initial = byteAt(pos)
        val majorType = initial ushr 5
        val additionalInfo = initial and 0x1F
        val argumentLength = when (additionalInfo) {
            in 0..23 -> 0
            24 -> 1
            25 -> 2
            26 -> 4
            27 -> 8
            else -> error("unexpected additional information $additionalInfo")
        }
        var argument = if (argumentLength == 0) additionalInfo.toLong() else 0L
        for (i in 1..argumentLength) argument = (argument shl 8) or byteAt(pos + i).toLong()
        val headEnd = pos + 1 + argumentLength
        val indefinite = random.nextBoolean()
        when (majorType) {
            MAJOR_BYTES, MAJOR_TEXT -> {
                val contentEnd = headEnd + argument.toInt()
                if (indefinite) chunked(majorType, headEnd, contentEnd) else copy(pos, contentEnd)
                pos = contentEnd
            }

            MAJOR_ARRAY, MAJOR_MAP -> {
                if (indefinite) output += ((majorType shl 5) or INDEFINITE).toByte() else copy(pos, headEnd)
                pos = headEnd
                repeat(argument.toInt() * (if (majorType == MAJOR_MAP) 2 else 1)) { item() }
                if (indefinite) output += BREAK.toByte()
            }

            MAJOR_TAG -> {
                copy(pos, headEnd)
                pos = headEnd
                item()
            }

            else -> {
                copy(pos, headEnd)
                pos = headEnd
            }
        }
    }

    private fun copy(from: Int, to: Int) {
        for (i in from until to) output += input[i]
    }

    /** Writes the content [from] until [to] as an indefinite-length string of [majorType], in random chunks. */
    private fun chunked(majorType: Int, from: Int, to: Int) {
        output += ((majorType shl 5) or INDEFINITE).toByte()
        // A text chunk must not split a code point: never cut before a continuation byte.
        val cuts = (from + 1 until to).filter {
            (majorType != MAJOR_TEXT || byteAt(it) and 0xC0 != 0x80) && random.nextInt(3) == 0
        }
        val bounds = listOf(from) + cuts + to
        // An empty string has no chunk at all one time in two, if allowed.
        if (from < to || !chunklessStrings || random.nextBoolean()) for (i in 1 until bounds.size) chunk(majorType, bounds[i - 1], bounds[i])
        // One time in four, an empty chunk at the end.
        if (random.nextInt(4) == 0) chunk(majorType, to, to)
        output += BREAK.toByte()
    }

    /** Writes one definite-length chunk of [majorType] with the content [from] until [to], in preferred encoding. */
    private fun chunk(majorType: Int, from: Int, to: Int) {
        val length = to - from
        val initial = majorType shl 5
        when {
            length < 24 -> output += (initial or length).toByte()
            length <= 0xFF -> {
                output += (initial or 24).toByte()
                output += length.toByte()
            }

            else -> {
                output += (initial or 25).toByte()
                output += (length shr 8).toByte()
                output += length.toByte()
            }
        }
        copy(from, to)
    }

    private companion object {
        const val MAJOR_BYTES = 2
        const val MAJOR_TEXT = 3
        const val MAJOR_ARRAY = 4
        const val MAJOR_MAP = 5
        const val MAJOR_TAG = 6
        const val INDEFINITE = 31
        const val BREAK = 0xFF
    }
}

private val cborEdgeCases = listOf(
    "00", // 0
    "1800", // 0_0
    "1bffffffffffffffff", // 18446744073709551615
    "3bffffffffffffffff", // -18446744073709551616
    "40", // h''
    "60", // ""
    "80", // []
    "a0", // {}
    "f4", // false
    "f5", // true
    "f6", // null
    "f97e00", // NaN (half precision)
    "c1c201", // 1(2(1))
)

private class CborItemWriter(private val random: Random, private val maxCount: Int, private val maxLength: Int) {
    private val bytes = ArrayList<Byte>()

    fun toByteArray(): ByteArray = bytes.toByteArray()

    fun item(depth: Int) {
        if (depth > 0 && random.nextInt(100) < 35) container(depth) else scalar()
    }

    private fun container(depth: Int) {
        when (random.nextInt(3)) {
            0 -> random.nextInt(maxCount + 1).let { count ->
                head(MAJOR_ARRAY, count.toULong())
                repeat(count) { item(depth - 1) }
            }

            1 -> random.nextInt(maxCount + 1).let { count ->
                head(MAJOR_MAP, count.toULong())
                repeat(count) { index ->
                    key(index)
                    item(depth - 1)
                }
            }

            else -> {
                head(MAJOR_TAG, argument())
                item(depth - 1)
            }
        }
    }

    private fun scalar() {
        when (random.nextInt(9)) {
            0, 1 -> head(MAJOR_UNSIGNED, argument())
            2 -> head(MAJOR_NEGATIVE, argument())
            3 -> random.nextInt(maxLength + 1).let { length ->
                head(MAJOR_BYTES, length.toULong())
                repeat(length) { bytes += random.nextInt(256).toByte() }
            }

            4 -> utf8(random.nextInt(maxLength + 1)).let { text ->
                head(MAJOR_TEXT, text.size.toULong())
                bytes += text
            }

            5 -> bytes += (0xF4 + random.nextInt(3)).toByte() // false, true, null
            6 -> float(0xF9, 2)
            7 -> float(0xFA, 4)
            else -> float(0xFB, 8)
        }
    }

    private fun float(initialByte: Int, size: Int) {
        bytes += initialByte.toByte()
        repeat(size) { bytes += random.nextInt(256).toByte() }
    }

    /** An argument from one of the five head widths, so that every width (preferred) occurs. */
    private fun argument(): ULong = when (random.nextInt(5)) {
        0 -> random.nextInt(0, 24).toULong()
        1 -> random.nextInt(24, 0x100).toULong()
        2 -> random.nextInt(0x100, 0x1_0000).toULong()
        3 -> random.nextLong(0x1_0000, 0x1_0000_0000).toULong()
        else -> random.nextLong().toULong() or 0x1_0000_0000uL
    }

    /** Writes a head, one time in four with a longer argument than needed (if there is one). */
    /** A map key whose value differs for every [index]: an integer, a text string or a byte string. */
    private fun key(index: Int) {
        val content = when (random.nextInt(3)) {
            0 -> return head(MAJOR_UNSIGNED, index.toULong())
            1 -> "k$index".encodeToByteArray().also { head(MAJOR_TEXT, it.size.toULong()) }
            else -> "b$index".encodeToByteArray().also { head(MAJOR_BYTES, it.size.toULong()) }
        }
        content.forEach { bytes += it }
    }

    private fun head(majorType: Int, argument: ULong) {
        val preferred = when {
            argument < 24uL -> 0
            argument <= 0xFFuL -> 1
            argument <= 0xFFFFuL -> 2
            argument <= 0xFFFF_FFFFuL -> 3
            else -> 4
        }
        // width 0: argument in the initial byte; widths 1..4: additional information 24..27, 1, 2, 4 or 8 bytes
        val width = if (preferred < 4 && random.nextInt(4) == 0) random.nextInt(preferred + 1, 5) else preferred
        val initial = majorType shl 5
        if (width == 0) {
            bytes += (initial or argument.toInt()).toByte()
        } else {
            bytes += (initial or (23 + width)).toByte()
            val size = 1 shl (width - 1)
            for (i in size - 1 downTo 0) bytes += (argument shr (8 * i)).toByte()
        }
    }

    /** Valid UTF-8 for [codePoints] code points: one to four bytes each, no surrogates, nothing above U+10FFFF. */
    private fun utf8(codePoints: Int): List<Byte> {
        val result = ArrayList<Byte>()
        repeat(codePoints) {
            val codePoint = when (random.nextInt(4)) {
                0 -> random.nextInt(0, 0x80)
                1 -> random.nextInt(0x80, 0x800)
                2 -> if (random.nextBoolean()) random.nextInt(0x800, 0xD800) else random.nextInt(0xE000, 0x1_0000)
                else -> random.nextInt(0x1_0000, 0x11_0000)
            }
            when {
                codePoint < 0x80 -> result += codePoint.toByte()
                codePoint < 0x800 -> {
                    result += (0xC0 or (codePoint shr 6)).toByte()
                    result += (0x80 or (codePoint and 0x3F)).toByte()
                }

                codePoint < 0x1_0000 -> {
                    result += (0xE0 or (codePoint shr 12)).toByte()
                    result += (0x80 or ((codePoint shr 6) and 0x3F)).toByte()
                    result += (0x80 or (codePoint and 0x3F)).toByte()
                }

                else -> {
                    result += (0xF0 or (codePoint shr 18)).toByte()
                    result += (0x80 or ((codePoint shr 12) and 0x3F)).toByte()
                    result += (0x80 or ((codePoint shr 6) and 0x3F)).toByte()
                    result += (0x80 or (codePoint and 0x3F)).toByte()
                }
            }
        }
        return result
    }

    private companion object {
        const val MAJOR_UNSIGNED = 0
        const val MAJOR_NEGATIVE = 1
        const val MAJOR_BYTES = 2
        const val MAJOR_TEXT = 3
        const val MAJOR_ARRAY = 4
        const val MAJOR_MAP = 5
        const val MAJOR_TAG = 6
    }
}
