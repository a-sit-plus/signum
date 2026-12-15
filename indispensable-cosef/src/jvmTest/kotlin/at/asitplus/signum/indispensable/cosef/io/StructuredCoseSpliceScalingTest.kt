package at.asitplus.signum.indispensable.cosef.io

import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import kotlinx.serialization.builtins.ListSerializer
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

private const val COUNT = 30_000

/** A definite-length array (head 0x99 0x7530) of [COUNT] items `0x00`: 30 003 bytes. */
private val receivedList: ByteArray = byteArrayOf(0x99.toByte(), 0x75, 0x30) + ByteArray(COUNT)

/** Re-encoding many received raw values reads each structure once, so it takes time linear in their number. */
val StructuredCoseSpliceScalingTest by matrixSuite {

    "re-encoding 30 000 received raw items takes time linear in their number (well under 5 s)" {
        val serializer = ListSerializer(CborRaw.InlineSerializer)
        val decoded = coseCompliantSerializer.decodeFromByteArray(serializer, receivedList)
        val start = TimeSource.Monotonic.markNow()
        val encoded = coseCompliantSerializer.encodeToByteArray(serializer, decoded)
        val elapsed = start.elapsedNow()
        encoded.contentEquals(receivedList) shouldBe true
        (elapsed < 5.seconds) shouldBe true
    }
}
