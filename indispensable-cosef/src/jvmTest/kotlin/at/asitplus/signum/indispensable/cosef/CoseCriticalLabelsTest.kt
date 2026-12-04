@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.assertions.withClue
import io.kotest.matchers.shouldBe
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.CborLabel

@Serializable
private data class AlgorithmOnlyHeader(@CborLabel(1) override val algorithm: CoseAlgorithm) : CoseHeader

val CoseCriticalLabelsTest by matrixSuite {
    Signum.installSupreme()

    "Sign1 rejects a wire critical label declined by the callback even if the model omits crit" {
        // The protected map is {1: -7, 2: [-65537], -65537: "x"}.
        // Label 1 selects ES256. Label 2 (crit) marks the extension at -65537 as critical.
        // The required unprotected bucket is empty because all fixture parameters are protected (RFC 9052, Section 3).
        val header = CoseHeaderWrapped.fromParts<AlgorithmOnlyHeader>(
            protectedHeader = "A3012602813A000100003A000100006178".hexToByteArray(),
            unprotectedHeader = CborRaw.deserialize("A0".hexToByteArray()),
        )
        val signer = CoseSigner(Signer.Ephemeral { ec {} })

        // The model declares only alg. Signing must still pass the wire label to processCritical
        // and abort when the callback declines it.
        val criticalLabel = CoseHeaderLabel.Numeric(-65537)
        val seen = mutableListOf<CoseHeaderLabel>()
        withClue("Signing must fail when processCritical rejects wire label -65537") {
            shouldThrow<IllegalArgumentException> {
                signer.sign1(header, "test".encodeToByteArray(), processCritical = { label ->
                    seen += label
                    label != criticalLabel
                })
            }
        }
        seen shouldBe listOf(criticalLabel)
    }
}
