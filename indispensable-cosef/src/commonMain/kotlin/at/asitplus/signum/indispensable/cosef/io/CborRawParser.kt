package at.asitplus.signum.indispensable.cosef.io

import kotlinx.serialization.SerializationException
import kotlin.math.pow

/**
 * Span reader backing [CborRaw]: validates CBOR data items in place (no copies, no allocations proportional to
 * declared lengths) and locates their boundaries.
 *
 * Accepted: items of all major types, including non-preferred (non-shortest) encodings, and indefinite-length byte
 * strings, text strings, arrays and maps (RFC 8949, Section 3.2).
 * Rejected: additional info 31 on major types 0, 1 and 6, a break byte (`0xFF`) anywhere but as the terminator of an
 * indefinite-length item, an indefinite-length item without its break byte, an indefinite-length map with an odd
 * number of items, a chunk of an indefinite-length string that is not a definite-length string of the same major
 * type (RFC 8949, Section 3.2.3; no tags, no nested indefinite-length chunks), reserved additional info 28–30,
 * two-byte simple values below 32 (RFC 8949, Section 3.3), lengths or counts exceeding the remaining input,
 * invalid UTF-8 in text strings (checked per chunk, so a code point never spans two chunks), and nesting (arrays,
 * maps, tags) deeper than [MAX_DEPTH]. Indefinite-length arrays and maps count towards the nesting depth like
 * definite-length ones. With `checkKeys`, also maps with duplicate keys (RFC 8949, Section 5.6), compared by value:
 * integers by their value whatever their encoding, strings by their content whether chunked or not, tags included.
 */
internal object CborRawParser {

    /** Maximum nesting depth of arrays, maps and tags, counted from the outermost item (depth 0). */
    const val MAX_DEPTH = 256

    const val MAJOR_UNSIGNED = 0
    const val MAJOR_NEGATIVE = 1
    const val MAJOR_BYTES = 2
    const val MAJOR_TEXT = 3
    const val MAJOR_ARRAY = 4
    const val MAJOR_MAP = 5
    const val MAJOR_TAG = 6
    const val MAJOR_SIMPLE = 7

    /** Additional information 31: indefinite length for major types 2–5, the break byte for major type 7. */
    const val INDEFINITE = 31

    /** The break byte, which terminates an indefinite-length item (RFC 8949, Section 3.2.1). */
    const val BREAK = 0xFF

    /**
     * Initial byte plus argument of a data item.
     * [argument] holds the raw 64 bits of the argument (to be interpreted as unsigned); it is 0 for an
     * [indefinite] item, whose length or count is given by its break byte instead.
     */
    class Head(val majorType: Int, val additionalInfo: Int, val argument: Long, val length: Int) {
        /** `true` for an indefinite-length byte string, text string, array or map. */
        val indefinite: Boolean get() = additionalInfo == INDEFINITE
    }

    private fun fail(message: String): Nothing = throw SerializationException("Malformed CBOR: $message")

    /** `true` if the byte at [pos] (which must be before the end of [buffer]) is the break byte. */
    fun isBreak(buffer: ByteArray, pos: Int): Boolean = (buffer[pos].toInt() and 0xFF) == BREAK

    /**
     * Reads and validates the head of the item at [pos], which must end at or before [limit]. A break byte is rejected
     * here: [scan] consumes it where it terminates an indefinite-length item.
     */
    fun readHead(buffer: ByteArray, pos: Int, limit: Int): Head {
        if (pos >= limit) fail("unexpected end of input at offset $pos")
        val initial = buffer[pos].toInt() and 0xFF
        val majorType = initial ushr 5
        val additionalInfo = initial and 0x1F
        val argumentLength = when (additionalInfo) {
            in 0..23 -> 0
            24 -> 1
            25 -> 2
            26 -> 4
            27 -> 8
            INDEFINITE -> when (majorType) {
                MAJOR_BYTES, MAJOR_TEXT, MAJOR_ARRAY, MAJOR_MAP -> return Head(majorType, additionalInfo, 0L, 1)
                MAJOR_SIMPLE -> fail("unexpected break byte at offset $pos")
                else -> fail("indefinite length is not allowed for major type $majorType at offset $pos")
            }

            else -> fail("reserved additional information $additionalInfo at offset $pos")
        }
        if (argumentLength > limit - pos - 1) fail("unexpected end of input in head at offset $pos")
        var argument = if (argumentLength == 0) additionalInfo.toLong() else 0L
        for (i in 1..argumentLength) argument = (argument shl 8) or (buffer[pos + i].toLong() and 0xFF)
        if (majorType == MAJOR_SIMPLE && additionalInfo == 24 && argument < 32)
            fail("two-byte encoding of simple value $argument at offset $pos")
        return Head(majorType, additionalInfo, argument, 1 + argumentLength)
    }

    /** Throws unless the unsigned [argument] is at most [available]; returns it as [Int]. */
    private fun boundedBy(argument: Long, available: Int, what: String, pos: Int): Int {
        if (argument < 0 || argument > available) fail("$what at offset $pos exceeds the remaining input")
        return argument.toInt()
    }

    /**
     * Validates the complete item (including tags and all nested items) starting at [start], which must end at or
     * before [limit], and returns its end offset (exclusive). The end of an indefinite-length item is just past its
     * break byte. With [checkKeys], every map at any depth must have distinct keys; checking costs O(k log k) key
     * comparisons per map of k entries, so a single scan of the input stays near-linear.
     */
    fun scan(buffer: ByteArray, start: Int, limit: Int, depth: Int = 0, checkKeys: Boolean = false): Int {
        var pos = start
        var currentDepth = depth
        var head = readHead(buffer, pos, limit)
        while (head.majorType == MAJOR_TAG) {
            if (++currentDepth > MAX_DEPTH) fail("nesting depth exceeds $MAX_DEPTH at offset $pos")
            pos += head.length
            head = readHead(buffer, pos, limit)
        }
        val contentStart = pos + head.length
        return when (head.majorType) {
            MAJOR_UNSIGNED, MAJOR_NEGATIVE, MAJOR_SIMPLE -> contentStart
            MAJOR_BYTES, MAJOR_TEXT ->
                if (head.indefinite) scanChunks(buffer, pos, head.majorType, limit)
                else scanDefiniteString(buffer, pos, head, limit)

            MAJOR_ARRAY, MAJOR_MAP -> {
                if (++currentDepth > MAX_DEPTH) fail("nesting depth exceeds $MAX_DEPTH at offset $pos")
                val isMap = head.majorType == MAJOR_MAP
                val perEntry = if (isMap) 2 else 1
                // start offsets of the keys, followed by their end offsets, when checking keys
                val keys = if (checkKeys && isMap) ArrayList<Int>() else null
                var childPos = contentStart
                var items = 0
                fun scanItem() {
                    val childEnd = scan(buffer, childPos, limit, currentDepth, checkKeys)
                    if (keys != null && items % 2 == 0) { keys += childPos; keys += childEnd }
                    childPos = childEnd
                    items++
                }
                val end = if (head.indefinite) {
                    while (true) {
                        if (childPos >= limit) fail("missing break byte of the indefinite-length item at offset $pos")
                        if (isBreak(buffer, childPos)) break
                        scanItem()
                    }
                    if (items % perEntry != 0) fail("odd number of items in the indefinite-length map at offset $pos")
                    childPos + 1
                } else {
                    // each item takes at least one byte
                    val count = boundedBy(head.argument, (limit - contentStart) / perEntry, "item count", pos)
                    repeat(count * perEntry) { scanItem() }
                    childPos
                }
                if (keys != null && keys.size > 2) requireDistinctKeys(buffer, keys, pos)
                end
            }

            else -> error("unreachable")
        }
    }

    /**
     * Throws if two of the keys spanning `keys[2i]` until `keys[2i + 1]` are equal by value. Sorting their canonical
     * forms instead of hashing them keeps the worst case at O(k log k) comparisons, whatever keys an attacker picks.
     */
    private fun requireDistinctKeys(buffer: ByteArray, keys: List<Int>, mapPos: Int) {
        val canonical = (0 until keys.size / 2).map { canonicalKey(buffer, keys[2 * it], keys[2 * it + 1]) }
        val sorted = canonical.sortedWith(UNSIGNED_LEXICOGRAPHIC)
        for (i in 1 until sorted.size) if (sorted[i].contentEquals(sorted[i - 1]))
            fail("duplicate map key in the map at offset $mapPos")
    }

    private val UNSIGNED_LEXICOGRAPHIC = Comparator<ByteArray> { a, b ->
        for (i in 0 until minOf(a.size, b.size)) {
            val diff = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
            if (diff != 0) return@Comparator diff
        }
        a.size - b.size
    }

    /**
     * A byte form of the already validated item spanning [start] until [end] that is equal for two items exactly if
     * they are equal by value: each tag as `0xC0` and its 8-byte number, then an integer as its major type and 8-byte
     * argument, a string as its major type and its content (chunks joined), anything else as `0xFF` and its bytes.
     */
    private fun canonicalKey(buffer: ByteArray, start: Int, end: Int): ByteArray {
        var pos = start
        var tags = 0
        var head = readHead(buffer, pos, end)
        while (head.majorType == MAJOR_TAG) { tags++; pos += head.length; head = readHead(buffer, pos, end) }
        val valueStart = pos
        // the string content as (offset, length) pairs: one for a definite-length string, one per chunk otherwise
        val parts = ArrayList<Int>()
        when (head.majorType) {
            MAJOR_BYTES, MAJOR_TEXT -> if (!head.indefinite) {
                parts += valueStart + head.length; parts += head.argument.toInt()
            } else {
                var chunkPos = valueStart + 1
                while (!isBreak(buffer, chunkPos)) {
                    val chunk = readHead(buffer, chunkPos, end)
                    parts += chunkPos + chunk.length; parts += chunk.argument.toInt()
                    chunkPos += chunk.length + chunk.argument.toInt()
                }
            }
        }
        val valueSize = when (head.majorType) {
            MAJOR_UNSIGNED, MAJOR_NEGATIVE -> 8
            MAJOR_BYTES, MAJOR_TEXT -> (1 until parts.size step 2).sumOf { parts[it] }
            else -> end - valueStart
        }
        val out = ByteArray(9 * tags + 1 + valueSize)
        var o = 0
        fun long(value: Long) { for (shift in 56 downTo 0 step 8) out[o++] = (value ushr shift).toByte() }
        pos = start
        repeat(tags) { val tag = readHead(buffer, pos, end); out[o++] = 0xC0.toByte(); long(tag.argument); pos += tag.length }
        when (head.majorType) {
            MAJOR_UNSIGNED, MAJOR_NEGATIVE -> { out[o++] = head.majorType.toByte(); long(head.argument) }
            MAJOR_BYTES, MAJOR_TEXT -> {
                out[o++] = head.majorType.toByte()
                for (i in 0 until parts.size step 2) {
                    val _ = buffer.copyInto(out, o, parts[i], parts[i] + parts[i + 1])
                    o += parts[i + 1]
                }
            }
            else -> { out[o++] = 0xFF.toByte(); val _ = buffer.copyInto(out, o, valueStart, end) }
        }
        return out
    }

    /** Validates the definite-length string with [head] at [pos]; returns its end offset. */
    private fun scanDefiniteString(buffer: ByteArray, pos: Int, head: Head, limit: Int): Int {
        val contentStart = pos + head.length
        val length = boundedBy(head.argument, limit - contentStart, "string length", pos)
        if (head.majorType == MAJOR_TEXT && !isValidUtf8(buffer, contentStart, contentStart + length))
            fail("invalid UTF-8 in text string at offset $pos")
        return contentStart + length
    }

    /**
     * Validates the chunks of the indefinite-length string of [majorType] whose (one-byte) head is at [pos], up to and
     * including its break byte, and returns the offset just past the break byte. Each chunk must be a definite-length
     * string of the same major type, without tags (RFC 8949, Section 3.2.3); each text chunk must be valid UTF-8 on its
     * own.
     */
    private fun scanChunks(buffer: ByteArray, pos: Int, majorType: Int, limit: Int): Int {
        var chunkPos = pos + 1
        while (true) {
            if (chunkPos >= limit) fail("missing break byte of the indefinite-length string at offset $pos")
            if (isBreak(buffer, chunkPos)) return chunkPos + 1
            val chunk = readHead(buffer, chunkPos, limit)
            when {
                chunk.majorType == MAJOR_TAG -> fail("tagged chunk at offset $chunkPos in the indefinite-length string at offset $pos")
                chunk.majorType != majorType -> fail(
                    "chunk of major type ${chunk.majorType} at offset $chunkPos in the indefinite-length string of " +
                        "major type $majorType at offset $pos"
                )
                chunk.indefinite -> fail("nested indefinite-length chunk at offset $chunkPos in the indefinite-length string at offset $pos")
            }
            chunkPos = scanDefiniteString(buffer, chunkPos, chunk, limit)
        }
    }

    /** Strict UTF-8 validation: no overlong forms, no surrogates, nothing above U+10FFFF. */
    fun isValidUtf8(buffer: ByteArray, from: Int, to: Int): Boolean {
        fun cont(i: Int, range: IntRange = 0x80..0xBF) = i < to && (buffer[i].toInt() and 0xFF) in range
        var i = from
        while (i < to) {
            val b = buffer[i].toInt() and 0xFF
            i += when (b) {
                in 0x00..0x7F -> 1
                in 0xC2..0xDF -> if (cont(i + 1)) 2 else return false
                0xE0 -> if (cont(i + 1, 0xA0..0xBF) && cont(i + 2)) 3 else return false
                in 0xE1..0xEC, 0xEE, 0xEF -> if (cont(i + 1) && cont(i + 2)) 3 else return false
                0xED -> if (cont(i + 1, 0x80..0x9F) && cont(i + 2)) 3 else return false
                0xF0 -> if (cont(i + 1, 0x90..0xBF) && cont(i + 2) && cont(i + 3)) 4 else return false
                in 0xF1..0xF3 -> if (cont(i + 1) && cont(i + 2) && cont(i + 3)) 4 else return false
                0xF4 -> if (cont(i + 1, 0x80..0x8F) && cont(i + 2) && cont(i + 3)) 4 else return false
                else -> return false
            }
        }
        return true
    }

    /** Converts IEEE 754 half-precision bits to a [Double]. */
    fun halfToDouble(bits: Int): Double {
        val sign = if (bits and 0x8000 != 0) -1.0 else 1.0
        val exponent = (bits shr 10) and 0x1F
        val mantissa = bits and 0x3FF
        return sign * when (exponent) {
            0 -> mantissa * 2.0.pow(-24)
            31 -> if (mantissa == 0) Double.POSITIVE_INFINITY else Double.NaN
            else -> (mantissa + 1024) * 2.0.pow(exponent - 25)
        }
    }
}
