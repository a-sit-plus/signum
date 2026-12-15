package at.asitplus.signum.indispensable.josef

import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.comparables.shouldBeLessThan
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.measureTime

/**
 * A flattened view builds its JWS Signing Input on first access, so expanding a general JWS with N signatures over a
 * payload of size P does not encode the payload N times up front.
 */
val JwsGeneralToFlattenedScalingTest by matrixSuite {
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

    "Converting a general JWS to flattened views does not encode the payload per signature" {
        val tiny = general(1)
        val large = general(512 * 1024) // eager signing inputs would take about 175 MB
        repeat(3) { val _ = tiny.toFlattened() } // warm up
        val baseline = measureTime { val _ = tiny.toFlattened() }
        val amplified = measureTime { val _ = large.toFlattened() }
        amplified shouldBeLessThan baseline * 10 + 200.milliseconds
    }
}
