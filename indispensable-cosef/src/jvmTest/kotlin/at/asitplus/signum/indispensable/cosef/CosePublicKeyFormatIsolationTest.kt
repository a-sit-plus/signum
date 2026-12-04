package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.test.isolatedScenario
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

/**
 * Provider registration is global, so every scenario that registers a COSE key representation provider runs with
 * fresh library globals (see [isolatedScenario]).
 */
val CosePublicKeyFormatIsolationTest by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    fun scenario(name: String) = isolatedScenario(CosePublicKeyFormatScenarios::class.java, name)

    "a provider registered after installCosef" - {
        "decodes the COSE keys it claims" { scenario("newerProviderDecodes") }
        "encodes the keys it claims" { scenario("newerProviderEncodes") }
        "leaves the COSE keys it declines to the built-in provider" { scenario("decliningProviderFallsThrough") }
        "leaves the COSE keys it fails on to the built-in provider" { scenario("failingProviderFallsThrough") }
    }
    "a provider registered before the first COSE lookup is overridden by the built-in provider" {
        scenario("earlierProviderOverridden")
    }
}

/** Decodes and encodes EC keys like the built-in provider, but marks them: `marked` in the key, `kid` in the COSE key. */
private object MarkingEcFormat : CosePublicKeyFormatProvider {
    override fun encodeToCose(value: PublicKey) =
        (value as? EcdsaPublicKey)?.let { IndispensableCoseKeyFormats.encodeToCose(it)?.copy(keyId = byteArrayOf(7)) }

    override fun decodeFromCose(key: CoseKey) =
        IndispensableCoseKeyFormats.decodeFromCose(key)?.also { it.additionalProperties["marked"] = "yes" }
}

private object DecliningFormat : CosePublicKeyFormatProvider {
    override fun decodeFromCose(key: CoseKey): PublicKey? = null
}

private object FailingFormat : CosePublicKeyFormatProvider {
    override fun decodeFromCose(key: CoseKey): PublicKey = throw IllegalStateException("broken")
}

internal object CosePublicKeyFormatScenarios {
    /** The P-256 public key of RFC 9679 Section 6. */
    private val coseKey
        get() = CoseKey(
            type = CoseKeyType.EC2,
            keyParams = CoseKeyParams.EcYByteArrayParams(
                CoseEllipticCurve.P256,
                "65EDA5A12577C2BAE829437FE338701A10AAA375E1BB5B5DE108DE439C08551D".hexBytes(),
                "1E52ED75701163F7F9E40DDF9F341B3DC9BA860AF7E0CA7CA7E9EECD0084D19C".hexBytes(),
            )
        )

    private fun register(provider: CosePublicKeyFormatProvider) {
        Signum.installCosef()
        ServiceLoader.register<CosePublicKeyFormatProvider>(provider)
    }

    @JvmStatic fun newerProviderDecodes() {
        register(MarkingEcFormat)
        coseKey.toPublicKey().additionalProperties["marked"] shouldBe "yes"
    }

    @JvmStatic fun newerProviderEncodes() {
        val key = IndispensableCoseKeyFormats.decodeFromCose(coseKey)!!
        register(MarkingEcFormat)
        key.coseKey.keyId shouldBe byteArrayOf(7)
    }

    @JvmStatic fun decliningProviderFallsThrough() {
        register(DecliningFormat)
        coseKey.toPublicKey() shouldBe IndispensableCoseKeyFormats.decodeFromCose(coseKey)
    }

    @JvmStatic fun failingProviderFallsThrough() {
        register(FailingFormat)
        coseKey.toPublicKey() shouldBe IndispensableCoseKeyFormats.decodeFromCose(coseKey)
    }

    @JvmStatic fun earlierProviderOverridden() {
        ServiceLoader.register<CosePublicKeyFormatProvider>(MarkingEcFormat)
        coseKey.toPublicKey().additionalProperties["marked"] shouldBe null
    }
}
