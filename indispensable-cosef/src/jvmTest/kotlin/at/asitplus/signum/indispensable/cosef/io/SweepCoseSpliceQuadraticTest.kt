// Target: module indispensable-cosef, source set jvmTest (timing; the asymptotics are the same on every target, but
//         the time budget is calibrated for the JVM)
// Path:   indispensable-cosef/src/jvmTest/kotlin/at/asitplus/signum/indispensable/cosef/io/SweepCoseSpliceQuadraticTest.kt
//
// Finding: StructuredCoseEncoding.splice resolves every recorded raw value from the root again
// (StructuredCose.kt:412-413 -> resolve at :441-450), and each resolve calls node.items()/node.entries(), which
// re-scans and re-allocates the whole sibling list (CborView.children, CborView.kt:146-155). Encoding a structure
// with n CborRaw siblings therefore costs O(n^2). Decoding the same input is linear, so a received list of n small
// COSE messages / raw items (e.g. List<CoseSign1.Raw>, List<CborRaw>) that the application re-encodes (forwards,
// stores) costs quadratic time in the attacker's input size.
package at.asitplus.signum.indispensable.cosef.io

import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import kotlinx.serialization.builtins.ListSerializer
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

private const val COUNT = 30_000

/** A definite-length array (head 0x99 0x7530) of [COUNT] items `0x00`: 30 003 bytes. */
private val receivedList: ByteArray = byteArrayOf(0x99.toByte(), 0x75, 0x30) + ByteArray(COUNT)

val SweepCoseSpliceQuadraticTest by matrixSuite {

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
