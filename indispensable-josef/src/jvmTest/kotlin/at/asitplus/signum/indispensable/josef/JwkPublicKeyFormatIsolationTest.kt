package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.test.isolatedScenario
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

/**
 * Provider registration is global, so every scenario that registers a JWK representation provider runs with fresh
 * library globals (see [isolatedScenario]).
 */
val JwkPublicKeyFormatIsolationTest by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    fun scenario(name: String) = isolatedScenario(JwkPublicKeyFormatScenarios::class.java, name)

    "a provider registered after installJosef" - {
        "decodes the JWKs it claims" { scenario("newerProviderDecodes") }
        "encodes the keys it claims" { scenario("newerProviderEncodes") }
        "leaves the JWKs it declines to the built-in provider" { scenario("decliningProviderFallsThrough") }
        "leaves the JWKs it fails on to the built-in provider" { scenario("failingProviderFallsThrough") }
    }
    "a provider registered before the first JOSE lookup is overridden by the built-in provider" {
        scenario("earlierProviderOverridden")
    }
}

/** Decodes and encodes EC keys like the built-in provider, but marks them: `marked` in the key, `kid` in the JWK. */
private object MarkingEcFormat : JwkPublicKeyFormatProvider {
    override fun encodeToJwk(value: PublicKey) =
        (value as? EcdsaPublicKey)?.let { IndispensableJwkFormats.encodeToJwk(it)?.copy(keyId = "marked") }

    override fun decodeFromJwk(jwk: JsonWebKey) =
        IndispensableJwkFormats.decodeFromJwk(jwk)?.also { it.additionalProperties["marked"] = "yes" }
}

private object DecliningFormat : JwkPublicKeyFormatProvider {
    override fun decodeFromJwk(jwk: JsonWebKey): PublicKey? = null
}

private object FailingFormat : JwkPublicKeyFormatProvider {
    override fun decodeFromJwk(jwk: JsonWebKey): PublicKey = throw IllegalStateException("broken")
}

internal object JwkPublicKeyFormatScenarios {
    /** The P-256 public key of RFC 7517 Appendix A.1. */
    private val jwk
        get() = joseCompliantSerializer.decodeFromString(
            JsonWebKey.serializer(),
            """{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",""" +
                    """"y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}"""
        )

    private fun register(provider: JwkPublicKeyFormatProvider) {
        Signum.installJosef()
        ServiceLoader.register<JwkPublicKeyFormatProvider>(provider)
    }

    @JvmStatic fun newerProviderDecodes() {
        register(MarkingEcFormat)
        jwk.toPublicKey().additionalProperties["marked"] shouldBe "yes"
    }

    @JvmStatic fun newerProviderEncodes() {
        val key = IndispensableJwkFormats.decodeFromJwk(jwk)!!
        register(MarkingEcFormat)
        key.jsonWebKey.keyId shouldBe "marked"
    }

    @JvmStatic fun decliningProviderFallsThrough() {
        register(DecliningFormat)
        jwk.toPublicKey() shouldBe IndispensableJwkFormats.decodeFromJwk(jwk)
    }

    @JvmStatic fun failingProviderFallsThrough() {
        register(FailingFormat)
        jwk.toPublicKey() shouldBe IndispensableJwkFormats.decodeFromJwk(jwk)
    }

    @JvmStatic fun earlierProviderOverridden() {
        ServiceLoader.register<JwkPublicKeyFormatProvider>(MarkingEcFormat)
        jwk.toPublicKey().additionalProperties["marked"] shouldBe null
    }
}
