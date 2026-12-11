package at.asitplus.signum.indispensable.pki

/** The records of a generated table of [UnicodeTables]: `;`-separated, each a list of hex numbers separated by spaces. */
internal fun records(table: Array<String>): Sequence<IntArray> =
    table.asSequence().flatMap { it.splitToSequence(';') }.filter { it.isNotEmpty() }
        .map { record -> record.split(' ').map { it.toInt(16) }.toIntArray() }

/** A set of code points, from records `first [last]` sorted by `first`. */
internal class CodePointRanges(records: Sequence<IntArray>) {
    private val starts: IntArray
    private val ends: IntArray

    init {
        val ranges = records.toList()
        starts = IntArray(ranges.size) { ranges[it].first() }
        ends = IntArray(ranges.size) { ranges[it].last() }
    }

    operator fun contains(cp: Int): Boolean = starts.floorIndex(cp).let { it >= 0 && cp <= ends[it] }

    companion object {
        fun of(vararg ranges: IntRange) = CodePointRanges(ranges.asSequence().map { intArrayOf(it.first, it.last) })
    }
}

/** A map from code points to code point sequences, from records `key value…`. Records with the same key concatenate. */
internal class CodePointMap(records: Sequence<IntArray>) {
    private val keys: IntArray
    private val values: Array<IntArray>

    init {
        val byKey = records.groupBy { it.first() }
        keys = byKey.keys.sorted().toIntArray()
        values = Array(keys.size) { i -> byKey.getValue(keys[i]).flatMap { it.drop(1) }.toIntArray() }
    }

    operator fun get(cp: Int): IntArray? = keys.floorIndex(cp).let { if (it >= 0 && keys[it] == cp) values[it] else null }
}

/** The index of the last element of this sorted array that is at most [value], or -1. */
private fun IntArray.floorIndex(value: Int): Int {
    var low = 0
    var high = size - 1
    while (low <= high) {
        val mid = (low + high) ushr 1
        if (this[mid] <= value) low = mid + 1 else high = mid - 1
    }
    return high
}

/** A growable list of `Int`s without boxing. */
internal class IntList(capacity: Int) {
    private var values = IntArray(maxOf(capacity, 4))
    var size = 0
        private set

    operator fun get(index: Int) = values[index]
    operator fun set(index: Int, value: Int) { values[index] = value }

    fun add(value: Int) {
        if (size == values.size) values = values.copyOf(size * 2)
        values[size++] = value
    }

    fun truncate(newSize: Int) { size = newSize }
}

/** The code points of this string, or `null` if it contains an unpaired surrogate. */
internal fun String.codePointsOrNull(): IntList? {
    val out = IntList(length)
    var i = 0
    while (i < length) {
        val c = this[i++]
        when {
            c.isHighSurrogate() && i < length && this[i].isLowSurrogate() ->
                out.add(0x10000 + ((c.code - 0xD800) shl 10) + (this[i++].code - 0xDC00))
            c.isSurrogate() -> return null
            else -> out.add(c.code)
        }
    }
    return out
}

internal fun StringBuilder.appendCodePoint(cp: Int) {
    if (cp < 0x10000) append(cp.toChar())
    else {
        append((0xD800 + ((cp - 0x10000) shr 10)).toChar())
        append((0xDC00 + ((cp - 0x10000) and 0x3FF)).toChar())
    }
}
