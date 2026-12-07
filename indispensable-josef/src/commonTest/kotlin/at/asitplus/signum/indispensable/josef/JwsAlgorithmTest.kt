package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.*
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.encodeToJsonElement

val digestBugTest by matrixSuite {
    data(JwsAlgorithm.Signature.entries, nameFn = { it.identifier }) - { algorithm ->
        val json = joseCompliantSerializer.encodeToJsonElement(algorithm)
        val decoded = joseCompliantSerializer.decodeFromJsonElement<JwsAlgorithm.Signature>(json)

        "decodes to the same instance" {
            decoded shouldBeSameInstanceAs algorithm
        }
        "decoded digest matches the pre-hashed signature format" {
            decoded.algorithm.preHashedSignatureFormat shouldBe algorithm.algorithm.preHashedSignatureFormat
        }
        "deprecated digest returns the pre-hashed signature format" {
            @Suppress("DEPRECATION")
            algorithm.digest shouldBe algorithm.algorithm.preHashedSignatureFormat
        }
    }
}
