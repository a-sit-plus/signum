package at.asitplus.signum.indispensable.josef.mldsa

import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.josef.JsonWebAlgorithm
import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsAlgorithmSerializer
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.test.isolatedScenario
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.serialization.SerializationException

/**
 * Whether the bridge is installed is global state, so every scenario runs with fresh library globals
 * (see [isolatedScenario]).
 */
val MlDsaJwsIsolationTest by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    fun scenario(name: String, vararg arguments: String) =
        isolatedScenario(MlDsaJwsScenarios::class.java, name, *arguments)

    data(listOf("ML-DSA-65", "ML-DSA-87"), nameFn = { it }) - { identifier ->
        "without the bridge installed" - {
            "decodes as UNKNOWN in JsonWebKey.alg" { scenario("jwkAlgorithmWithoutBridge", identifier) }
            "is rejected by the JWS algorithm serializer" { scenario("jwsAlgorithmWithoutBridge", identifier) }
            "stays unknown after reading the companion getter" { scenario("getterInstallsNothing", identifier) }
        }
        "with the bridge installed" - {
            "decodes to the bridge's value in JsonWebKey.alg" { scenario("jwkAlgorithmWithBridge", identifier) }
        }
    }
}

internal object MlDsaJwsScenarios {
    private fun jwkAlgorithm(identifier: String) =
        joseCompliantSerializer.decodeFromString(JsonWebKey.serializer(), """{"kty":"EC","alg":"$identifier"}""").algorithm

    private fun bridgeValue(identifier: String) = when (identifier) {
        "ML-DSA-65" -> JwsAlgorithm.Signature.ML_DSA_65
        "ML-DSA-87" -> JwsAlgorithm.Signature.ML_DSA_87
        else -> error("Unexpected identifier $identifier")
    }

    @JvmStatic fun jwkAlgorithmWithoutBridge(identifier: String) {
        jwkAlgorithm(identifier).shouldBeInstanceOf<JsonWebAlgorithm.UNKNOWN>().identifier shouldBe identifier
    }

    @JvmStatic fun jwsAlgorithmWithoutBridge(identifier: String) {
        shouldThrow<SerializationException> {
            joseCompliantSerializer.decodeFromString(JwsAlgorithmSerializer, "\"$identifier\"")
        }
    }

    @JvmStatic fun getterInstallsNothing(identifier: String) {
        bridgeValue(identifier).identifier shouldBe identifier
        jwkAlgorithm(identifier).shouldBeInstanceOf<JsonWebAlgorithm.UNKNOWN>().identifier shouldBe identifier
    }

    @JvmStatic fun jwkAlgorithmWithBridge(identifier: String) {
        Signum.installJosefMlDsa()
        jwkAlgorithm(identifier) shouldBeSameInstanceAs bridgeValue(identifier)
    }
}
