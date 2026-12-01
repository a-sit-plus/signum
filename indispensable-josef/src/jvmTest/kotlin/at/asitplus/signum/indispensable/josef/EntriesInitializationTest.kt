package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.test.isolatedScenario
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.collections.shouldContainAll
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeSameInstanceAs
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

/**
 * JOSE constants and `entries` must be non-null and consistent with the `indispensable` constants they reference,
 * regardless of which class gets initialized first. Each scenario runs with fresh library globals (see
 * [isolatedScenario]), so its first statement decides the class-initialization order.
 */
val JoseEntriesInitializationTest by matrixSuite {
    for (scenario in JoseEntriesInitializationScenarios.all) {
        test(scenario) { isolatedScenario(JoseEntriesInitializationScenarios::class.java, scenario) }
    }
}

internal object JoseEntriesInitializationScenarios {

    val all = listOf(
        "jsonWebAlgorithmEntriesFirst", "jwsEntriesFirst", "jwsEcConstantFirst", "jwsEcEntriesFirst",
        "jwsRsaEntriesFirst", "jwsMacEntriesFirst", "jwsDecodeFirst", "jweEntriesFirst", "jweSymmetricFirst",
        "jweHpkeEntriesFirst", "jwkDecodeFirst", "jwkFromParsedKeyFirst",
    )

    @JvmStatic fun jsonWebAlgorithmEntriesFirst() { JsonWebAlgorithm.entries.size shouldNotBe 0; verify() }
    @JvmStatic fun jwsEntriesFirst() { JwsAlgorithm.entries.size shouldNotBe 0; verify() }
    @JvmStatic fun jwsEcConstantFirst() {
        JwsAlgorithm.Signature.EC.ES256.algorithm.requiredCurve shouldBeSameInstanceAs ECCurve.SECP_256_R_1
        verify()
    }
    @JvmStatic fun jwsEcEntriesFirst() { JwsAlgorithm.Signature.EC.entries.size shouldBe 3; verify() }
    @JvmStatic fun jwsRsaEntriesFirst() { JwsAlgorithm.Signature.RSA.entries.size shouldNotBe 0; verify() }
    @JvmStatic fun jwsMacEntriesFirst() { JwsAlgorithm.MAC.entries.size shouldNotBe 0; verify() }
    @JvmStatic fun jwsDecodeFirst() {
        val decoded = joseCompliantSerializer.decodeFromString(JwsAlgorithm.serializer(), "\"ES384\"")
        verify()
        decoded shouldBeSameInstanceAs JwsAlgorithm.Signature.EC.ES384
    }
    @JvmStatic fun jweEntriesFirst() { JweAlgorithm.entries.size shouldNotBe 0; verify() }
    @JvmStatic fun jweSymmetricFirst() { JweAlgorithm.Symmetric.entries.size shouldBe 6; verify() }
    @JvmStatic fun jweHpkeEntriesFirst() { JweAlgorithm.HPKE.entries.size shouldBe 8; verify() }
    @JvmStatic fun jwkDecodeFirst() {
        val jwk = joseCompliantSerializer.decodeFromString(JsonWebKey.serializer(), """{"crv":"P-521","kty":"EC"}""")
        verify()
        jwk.curve shouldBeSameInstanceAs ECCurve.SECP_521_R_1
    }
    @JvmStatic fun jwkFromParsedKeyFirst() {
        val jca = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val jwk = PublicKey.fromAsn1(jca.public.encoded).toJsonWebKey()
        verify()
        jwk.curve shouldBeSameInstanceAs ECCurve.SECP_256_R_1
    }

    private fun verify() {
        listOf<Any?>(ECCurve.SECP_256_R_1, ECCurve.SECP_384_R_1, ECCurve.SECP_521_R_1).forEach { it shouldNotBe null }
        for (entries in listOf<Set<Any?>>(
            JsonWebAlgorithm.entries, JwsAlgorithm.entries, JwsAlgorithm.Signature.entries,
            JwsAlgorithm.Signature.EC.entries, JwsAlgorithm.Signature.RSA.entries, JwsAlgorithm.MAC.entries,
            JweAlgorithm.entries, JweAlgorithm.Symmetric.entries, JweAlgorithm.HPKE.entries, JweAlgorithm.HPKE_KE.entries,
        )) {
            entries.forEach { it shouldNotBe null }
        }
        JsonWebAlgorithm.entries.toList<Any?>() shouldContainAll JwsAlgorithm.entries + JweAlgorithm.entries
        JwsAlgorithm.Signature.entries.forEach { (it.algorithm as Any?) shouldNotBe null }
        JwsAlgorithm.MAC.entries.forEach { (it.algorithm as Any?) shouldNotBe null }
        JweAlgorithm.Symmetric.entries.forEach { (it.algorithm as Any?) shouldNotBe null }
        JwsAlgorithm.Signature.EC.ES256.algorithm.requiredCurve shouldBeSameInstanceAs ECCurve.SECP_256_R_1
        JwsAlgorithm.Signature.EC.ES384.algorithm.requiredCurve shouldBeSameInstanceAs ECCurve.SECP_384_R_1
        JwsAlgorithm.Signature.EC.ES512.algorithm.requiredCurve shouldBeSameInstanceAs ECCurve.SECP_521_R_1
    }
}
