package at.asitplus.signum.indispensable.cosef.io

import kotlinx.serialization.SerializationException
import kotlin.math.pow

/**
 * Span reader backing [CborRaw]: validates CBOR data items in place (no copies, no allocations proportional to
 * declared lengths) and locates their boundaries.
 *
 * Accepted: definite-length items of all major types, including non-preferred (non-shortest) encodings.
 * Rejected: indefinite lengths and the break byte (additional info 31), reserved additional info 28–30,
 * two-byte simple values below 32 (RFC 8949, Section 3.3), lengths or counts exceeding the remaining input,
 * invalid UTF-8 in text strings, and nesting (arrays, maps, tags) deeper than [MAX_DEPTH].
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

    /**
     * Initial byte plus argument of a data item.
     * [argument] holds the raw 64 bits of the argument (to be interpreted as unsigned).
     */
    class Head(val majorType: Int, val additionalInfo: Int, val argument: Long, val length: Int)

    private fun fail(message: String): Nothing = throw SerializationException("Malformed CBOR: $message")

    /** Reads and validates the head of the item at [pos], which must end at or before [limit]. */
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
            31 -> if (majorType == MAJOR_SIMPLE) fail("unexpected break byte at offset $pos")
            else fail("indefinite length (major type $majorType) at offset $pos is not supported")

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
     * before [limit], and returns its end offset (exclusive).
     */
    fun scan(buffer: ByteArray, start: Int, limit: Int, depth: Int = 0): Int {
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
            MAJOR_BYTES, MAJOR_TEXT -> {
                val length = boundedBy(head.argument, limit - contentStart, "string length", pos)
                if (head.majorType == MAJOR_TEXT && !isValidUtf8(buffer, contentStart, contentStart + length))
                    fail("invalid UTF-8 in text string at offset $pos")
                contentStart + length
            }

            MAJOR_ARRAY, MAJOR_MAP -> {
                if (++currentDepth > MAX_DEPTH) fail("nesting depth exceeds $MAX_DEPTH at offset $pos")
                val perEntry = if (head.majorType == MAJOR_MAP) 2 else 1
                // each item takes at least one byte
                val count = boundedBy(head.argument, (limit - contentStart) / perEntry, "item count", pos)
                var childPos = contentStart
                repeat(count * perEntry) { childPos = scan(buffer, childPos, limit, currentDepth) }
                childPos
            }

            else -> error("unreachable")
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
