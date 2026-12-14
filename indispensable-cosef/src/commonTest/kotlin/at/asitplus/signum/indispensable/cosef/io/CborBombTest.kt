package at.asitplus.signum.indispensable.cosef.io

import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.serializer

/** A CBOR head with major type [major] and the 8-byte argument [argument]. */
private fun head64(major: Int, argument: Long) =
    byteArrayOf(((major shl 5) or 27).toByte()) + ByteArray(8) { (argument shr (56 - 8 * it)).toByte() }

private class Bomb(val name: String, val serializer: KSerializer<*>, val bytes: ByteArray)

/**
 * The contract `coseCompliantSerializer` states in its KDoc: declared lengths beyond the input and nesting deeper than
 * 256 levels fail before kotlinx sees the input, whatever type is decoded. Without the pre-scan, kotlinx would try to
 * allocate the declared size or recurse into the nesting.
 */
val CborBombTest by matrixSuite {
    listOf(
        Bomb("an array declaring 2^31 elements", ListSerializer(Int.serializer()), head64(4, 1L shl 31) + byteArrayOf(1)),
        Bomb("a byte string declaring 2^62 bytes", ByteArraySerializer(), head64(2, 1L shl 62) + byteArrayOf(1)),
        Bomb("a text string declaring 2^40 bytes", String.serializer(), head64(3, 1L shl 40) + byteArrayOf(0x61)),
        Bomb("a map declaring 2^31 entries", CborRaw.InlineSerializer, head64(5, 1L shl 31) + byteArrayOf(1, 1)),
        Bomb("arrays nested 257 levels deep", CborRaw.InlineSerializer, ByteArray(257) { 0x81.toByte() } + byteArrayOf(0)),
        Bomb("tags nested 257 levels deep", CborRaw.InlineSerializer, ByteArray(257) { 0xC6.toByte() } + byteArrayOf(0)),
        Bomb(
            "indefinite arrays nested 257 levels deep",
            CborRaw.InlineSerializer,
            ByteArray(257) { 0x9F.toByte() } + byteArrayOf(0) + ByteArray(257) { 0xFF.toByte() },
        ),
    ).asData(nameFn = { "${it.name} is rejected with a SerializationException" }) test { bomb ->
        shouldThrow<SerializationException> {
            coseCompliantSerializer.decodeFromByteArray(bomb.serializer, bomb.bytes)
        }
    }

    // 64 levels is the depth coseCompliantSerializer's KDoc names as tested with default thread stack sizes. kotlinx
    // recurses per level, and the 512 KB stacks of Apple dispatch threads overflow at about 90 levels.
    "Nesting 64 levels deep decodes with default thread stack sizes" {
        val _ = coseCompliantSerializer.decodeFromByteArray(
            CborRaw.InlineSerializer, ByteArray(64) { 0x81.toByte() } + byteArrayOf(0)
        )
    }
}
