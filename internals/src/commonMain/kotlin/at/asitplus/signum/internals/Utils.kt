package at.asitplus.signum.internals

import kotlin.experimental.xor

infix fun <T : Any> T?.orLazy(block: () -> T) = if (this != null) lazyOf(this) else lazy(block)

/**
 * Returns an already-evaluated [Lazy] holding `this.provided()` if the receiver is non-`null`;
 * otherwise a [Lazy] that evaluates [fallback] on first access.
 */
fun <C, T> C?.orLazyNullable(
    provided: C.() -> T?,
    fallback: () -> T?,
) = if (this != null) lazyOf(this.provided()) else lazy(fallback)


/** Drops bytes at the start, or adds zero bytes at the start, until the [size] is reached */
fun ByteArray.ensureSize(size: Int): ByteArray = (this.size - size).let { toDrop ->
    when {
        toDrop > 0 -> this.copyOfRange(toDrop, this.size)
        toDrop < 0 -> ByteArray(-toDrop) + this
        else -> this
    }
}

@Suppress("NOTHING_TO_INLINE")
inline fun ByteArray.ensureSize(size: UInt) = ensureSize(size.toInt())

@Suppress("INVISIBLE_MEMBER", "INVISIBLE_REFERENCE")
inline fun <@kotlin.internal.OnlyInputTypes O, reified T : O> checkedAs(v: O): T =
    v as? T
        ?: throw IllegalArgumentException("Expected type was ${T::class.simpleName}, but was really ${if (v == null) "<null>" else v::class.simpleName}")

inline fun <I, O, reified T : O> checkedAsFn(crossinline fn: (I) -> O): (I) -> T = {
    checkedAs(fn(it))
}

infix fun ByteArray.xor(other: ByteArray): ByteArray {
    check(this.size == other.size)
    return ByteArray(this.size) { i -> this[i] xor other[i] }
}

class ImplementationError(message: String? = null) :
    Throwable("$message\nThis is an implementation error. Please report this bug at https://github.com/a-sit-plus/signum/issues/new/")

fun ByteArray.padStart(toSize: Int, pad: Byte = 0x00) = when {
    this.size < toSize -> (ByteArray(toSize - this.size) { pad } + this)
    else -> this
}

fun ByteArray.padStart(toSize: UInt, pad: Byte = 0x00) =
    padStart(toSize.toInt(), pad)


class ByteArrayView(private val a: ByteArray, private val off: Int = 0, val size: Int = a.size - off) {
    private val end get() = off + size

    init {
        require((0 <= this.off) && (this.end <= a.size))
    }

    operator fun get(i: Int) = a[off + i]
    operator fun set(i: Int, v: Byte) {
        a[off + i] = v
    }

    fun subview(off: Int, sz: Int): ByteArrayView {
        require(off + sz <= this.size)
        return ByteArrayView(a, this.off + off, sz)
    }

    fun copyOf() = a.copyOfRange(off, end)
    fun replaceWith(other: ByteArrayView) {
        require(size == other.size); other.a.copyInto(a, off, other.off, other.end)
    }

    fun xor_inplace(other: ByteArrayView) {
        require(size <= other.size); repeat(size) { this[it] = this[it] xor other[it] }
    }
}

fun ByteArray.subview(off: Int, sz: Int): ByteArrayView = ByteArrayView(this, off, sz)
val ByteArray.view get() = ByteArrayView(this)

fun ByteArrayView.toUIntArrayLE(buf: UIntArray) {
    check(buf.size * 4 == this.size)
    repeat(buf.size) { i ->
        buf[i] = (this[i * 4 + 3].toUByte().toUInt() shl 24) or
                (this[i * 4 + 2].toUByte().toUInt() shl 16) or
                (this[i * 4 + 1].toUByte().toUInt() shl 8) or
                (this[i * 4 + 0].toUByte().toUInt() shl 0)
    }
}

/**
 * Returns the value (0..15) of this hexadecimal digit, accepting upper- and lower-case letters.
 *
 * @throws IllegalArgumentException if this is not a hexadecimal digit
 */
fun Char.toHexValue() = when (this) {
    in '0'..'9' -> this - '0'
    in 'a'..'f' -> this - 'a' + 10
    in 'A'..'F' -> this - 'A' + 10
    else -> throw IllegalArgumentException("Invalid hex character '$this")
}

/**
 * Decodes the hexadecimal characters in [startIndex] (inclusive) until [endIndex] (exclusive) to bytes.
 * Both upper- and lower-case digits are accepted.
 *
 * @throws IndexOutOfBoundsException if either index is outside of this string
 * @throws IllegalArgumentException if [startIndex] exceeds [endIndex], the range has an odd length, or it contains a non-hexadecimal character
 */
fun String.hexToByteArray(
    startIndex: Int = 0,
    endIndex: Int = length,
): ByteArray {
    if (startIndex !in 0..length || endIndex !in 0..length) {
        throw IndexOutOfBoundsException(
            "Range [$startIndex, $endIndex) exceeds string length $length"
        )
    }
    require(startIndex <= endIndex) { "startIndex must not exceed endIndex" }

    val count = endIndex - startIndex
    require(count % 2 == 0) { "Hex input must contain an even number of characters" }

    return ByteArray(count / 2) { i ->
        val offset = startIndex + i * 2
        ((this[offset].toHexValue() shl 4) or this[offset + 1].toHexValue()).toByte()
    }
}

fun UIntArray.toLEByteArray(buf: ByteArrayView) {
    check(buf.size == this.size * 4)
    repeat(buf.size) { i ->
        buf[i] = (this[i / 4] shr (i % 4) * 8).toByte()
    }
}

fun Int.isPowerOfTwo() = this == 1 /*2^0=1*/ || ((this > 0) && ((this and (this - 1)) == 0))

/** Whether both lists are `null`, or hold arrays with equal contents in the same order. */
fun List<ByteArray>?.contentDeepEquals(other: List<ByteArray>?): Boolean = when {
    this == null || other == null -> this === other
    else -> size == other.size && indices.all { this[it].contentEquals(other[it]) }
}

/** A hash code of the contents of the arrays, consistent with [contentDeepEquals]. `0` for `null`. */
fun List<ByteArray>?.contentDeepHashCode(): Int = this?.fold(1) { hash, bytes -> 31 * hash + bytes.contentHashCode() } ?: 0

/**
 * Compares two byte arrays in time that depends only on their lengths, not on where they differ.
 * Use it for secrets and authentication tags. Lengths are not secret and are compared first.
 */
fun ByteArray.contentEqualsConstantTime(other: ByteArray): Boolean {
    if (size != other.size) return false
    var diff = 0
    for (i in indices) diff = diff or (this[i].toInt() xor other[i].toInt())
    return diff == 0
}
