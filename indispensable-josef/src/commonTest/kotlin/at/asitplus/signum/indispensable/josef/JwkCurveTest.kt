package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import kotlin.random.Random

val JwkCurveTest by matrixSuite {
    data(
        listOf(
            Triple("P-256", JwkCurve.P256, ECCurve.SECP_256_R_1),
            Triple("P-384", JwkCurve.P384, ECCurve.SECP_384_R_1),
            Triple("P-521", JwkCurve.P521, ECCurve.SECP_521_R_1),
        ),
        nameFn = { it.first },
    ) - { (crv, jwkCurve, curve) ->
        val key = JsonWebKey(type = JwkType.EC, curve = jwkCurve, x = Random.nextBytes(32), y = Random.nextBytes(32))
        val json = joseCompliantSerializer.encodeToString(JsonWebKey.serializer(), key)

        "encodes as its crv" { json shouldContain "\"crv\":\"$crv\"" }
        "decodes to the same constant" {
            (joseCompliantSerializer.decodeFromString(JsonWebKey.serializer(), json).curve === jwkCurve) shouldBe true
        }
        "maps to its built-in curve" { (jwkCurve.toEcCurve() === curve) shouldBe true }
    }
}
