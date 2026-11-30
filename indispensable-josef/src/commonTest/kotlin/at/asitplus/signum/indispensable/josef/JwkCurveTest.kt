package at.asitplus.signum.indispensable.josef

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.ShortWeierstrassCurve
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import kotlinx.serialization.SerializationException
import kotlin.random.Random

private val customCurve = object : ShortWeierstrassCurve by ECCurve.SECP_256_R_1 {
    override val name = "Custom curve"
    override val oid = ObjectIdentifier("1.3.6.1.4.1.55555.5")
}

val JwkCurveTest by matrixSuite {
    data(
        listOf("P-256" to ECCurve.SECP_256_R_1, "P-384" to ECCurve.SECP_384_R_1, "P-521" to ECCurve.SECP_521_R_1),
        nameFn = { it.first },
    ) test { (crv, curve) ->
        val key = JsonWebKey(type = JwkType.EC, curve = curve, x = Random.nextBytes(32), y = Random.nextBytes(32))
        val json = joseCompliantSerializer.encodeToString(JsonWebKey.serializer(), key)
        json shouldContain "\"crv\":\"$crv\""
        val decoded = joseCompliantSerializer.decodeFromString(JsonWebKey.serializer(), json)
        (decoded.curve === curve) shouldBe true
        decoded shouldBe key
    }

    "an unknown crv decodes to null" {
        val decoded = joseCompliantSerializer.decodeFromString(JsonWebKey.serializer(), """{"crv":"P-999","kty":"EC"}""")
        decoded.curve shouldBe null
    }

    "encoding a custom curve throws" {
        val key = JsonWebKey(type = JwkType.EC, curve = customCurve, x = Random.nextBytes(32), y = Random.nextBytes(32))
        shouldThrow<SerializationException> { joseCompliantSerializer.encodeToString(JsonWebKey.serializer(), key) }
    }
}
