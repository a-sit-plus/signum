package at.asitplus.signum.indispensable.cosef

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.longs.shouldBeLessThan
import io.kotest.matchers.string.shouldContain
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.cbor.CborLabel
import kotlin.time.TimeSource

@Serializable
private data class ScalingHeader(@CborLabel(1) override val algorithm: CoseAlgorithm? = null) : CoseHeader

/** [value] as 4 big-endian bytes. */
private fun be32(value: Int) = ByteArray(4) { (value shr (24 - 8 * it)).toByte() }

/** An unprotected header map with [count] integer labels (1000, 1001, …) mapped to 0; the last repeats 1000 if [duplicateLast]. */
private fun unprotectedWithLabels(count: Int, duplicateLast: Boolean = false): CborRaw {
    val entries = (0 until count).map { index ->
        val label = if (duplicateLast && index == count - 1) 1000 else 1000 + index
        byteArrayOf(0x1A) + be32(label) + byteArrayOf(0)
    }
    return CborRaw.deserialize(byteArrayOf(0xBA.toByte()) + be32(count) + entries.reduce(ByteArray::plus))
}

private fun fromBuckets(unprotected: CborRaw) =
    CoseHeaderWrapped.fromParts(ScalingHeader.serializer(), byteArrayOf(), unprotected)

val HeaderBucketScalingTest by matrixSuite {

    "Header label checks stay linear: 50 000 labels validate within seconds" {
        val unprotected = unprotectedWithLabels(50_000)
        val start = TimeSource.Monotonic.markNow()
        // Whether the header model accepts the unknown labels does not matter; the checks run first.
        val _ = catchingUnwrapped { fromBuckets(unprotected) }
        start.elapsedNow().inWholeSeconds shouldBeLessThan 10
    }

    "A duplicate among many labels is still detected" {
        shouldThrow<SerializationException> { fromBuckets(unprotectedWithLabels(1_000, duplicateLast = true)) }
            .message?.lowercase() shouldContain "duplicate"
    }
}
