// Target: indispensable-josef, src/commonTest/kotlin/at/asitplus/signum/indispensable/josef/
// (Timing-based. If commonTest timing is too noisy on JS/Native, move it to jvmTest unchanged.)
package at.asitplus.signum.indispensable.josef

import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.comparables.shouldBeLessThan
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.measureTime

/**
 * F5 made JwsGeneral.Raw.signatureInputs lazy, but JwsFlattened.Raw still builds its `signatureInput` eagerly
 * (JwsFlattened.kt:80-81). JwsGeneral.Raw.toFlattened() (JwsGeneral.kt:194-202) and the typed JwsGeneral.toFlattened()
 * therefore build one base64url copy of the whole payload per signature element again: input of size P + N·s retains
 * about N·(4/3)·P bytes. The cost of the conversion must not grow with payload size times signature count.
 */
val SweepJoseGeneralToFlattenedAmplificationTest by matrixSuite {
    val signatureCount = 256
    fun general(payloadSize: Int) = JwsGeneral.Raw(
        plainPayload = ByteArray(payloadSize) { 0x41 },
        signatureElements = List(signatureCount) {
            SignatureElement(
                plainSignature = ByteArray(64) { 1 },
                plainProtectedHeader = """{"alg":"ES256"}""".encodeToByteArray(),
            )
        },
    )

    "Converting a general JWS to flattened views does not copy the payload per signature" {
        val tiny = general(1)
        val large = general(512 * 1024) // 256 signatures x ~700 KB signing input = ~175 MB today
        repeat(3) { val _ = tiny.toFlattened() } // warm up
        val baseline = measureTime { val _ = tiny.toFlattened() }
        val amplified = measureTime { val _ = large.toFlattened() }
        // Fails today: the large case base64-encodes ~128 MiB and retains ~175 MB.
        amplified shouldBeLessThan baseline * 10 + 200.milliseconds
    }
}
