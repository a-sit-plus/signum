package at.asitplus.signum.indispensable

import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.test.isolatedScenario
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

/**
 * The built-in curve constants (`ECCurve.SECP_256_R_1` etc.) must be non-null and identical to the curves that parsing
 * yields, regardless of which class gets initialized first. Each scenario runs with fresh library globals, so the
 * class-initialization order is exactly the one the scenario sets up.
 *
 * Regression: when an EC key is parsed before anything touches `ECCurve`'s companion, the parse initializes
 * `BuiltInECCurve` first, and the companion's constants end up `null` for the rest of the process.
 */
val CurveConstantInitializationTest by matrixSuite {
    test("curve constants are set when an EC key is parsed before the constants are touched") {
        isolatedScenario(CurveConstantInitializationScenarios::class.java, "parseEcKeyFirst")
    }
    test("curve constants are set when the constants are touched first") {
        isolatedScenario(CurveConstantInitializationScenarios::class.java, "constantsFirst")
    }
}

internal object CurveConstantInitializationScenarios {

    @JvmStatic
    fun parseEcKeyFirst() {
        val parsed = parseP256Key()
        assertConstantsSet()
        parsed.curve shouldBeSameInstanceAs ECCurve.SECP_256_R_1
    }

    @JvmStatic
    fun constantsFirst() {
        assertConstantsSet()
        parseP256Key().curve shouldBeSameInstanceAs ECCurve.SECP_256_R_1
    }

    private fun parseP256Key(): EcdsaPublicKey {
        val jca = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        return PublicKey.fromAsn1(jca.public.encoded).shouldBeInstanceOf<EcdsaPublicKey>()
    }

    private fun assertConstantsSet() {
        (ECCurve.SECP_256_R_1 as Any?) shouldNotBe null
        (ECCurve.SECP_384_R_1 as Any?) shouldNotBe null
        (ECCurve.SECP_521_R_1 as Any?) shouldNotBe null
    }
}
