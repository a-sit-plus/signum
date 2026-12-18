package at.asitplus.signum.indispensable.pki

import java.io.ByteArrayOutputStream

internal fun tlv(tag: Int, content: ByteArray): ByteArray = ByteArrayOutputStream().apply {
    write(tag)
    when {
        content.size < 0x80 -> write(content.size)
        content.size < 0x100 -> { write(0x81); write(content.size) }
        content.size < 0x10000 -> { write(0x82); write(content.size shr 8); write(content.size) }
        else -> { write(0x83); write(content.size shr 16); write(content.size shr 8); write(content.size) }
    }
    write(content)
}.toByteArray()

/**
 * The [index]-th of 3^10 OIDs `1.3.a1…a11` whose content octets have one polynomial hash: every arc is a single octet
 * in 32..96, and two neighbouring octets differ by multiples of 31 and 1 that cancel.
 */
internal fun collidingOid(index: Int): ByteArray {
    val t = IntArray(12)
    var rest = index
    for (k in 1..10) { t[k] = rest % 3 - 1; rest /= 3 }
    return byteArrayOf(0x2B) + ByteArray(11) { j -> (64 + 31 * t[j] - t[j + 1]).toByte() }
}
