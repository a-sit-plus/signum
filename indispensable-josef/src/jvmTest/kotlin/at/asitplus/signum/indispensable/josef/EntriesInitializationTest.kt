package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaSignature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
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
    data(JoseEntriesInitializationScenarios.all, nameFn = { it }) test { scenario ->
        isolatedScenario(JoseEntriesInitializationScenarios::class.java, scenario)
    }
}

internal object JoseEntriesInitializationScenarios {

    val all = listOf(
        "jsonWebAlgorithmEntriesFirst", "jwsEntriesFirst", "jwsEcConstantFirst", "jwsEcEntriesFirst",
        "jwsRsaEntriesFirst", "jwsMacEntriesFirst", "jwsDecodeFirst", "jweEntriesFirst", "jweSymmetricFirst",
        "jweHpkeEntriesFirst", "jwkDecodeFirst", "jwkFromParsedKeyFirst",
        "jwsSignatureCompanionFirst", "jwsDataObjectThenAliasFirst", "toJwsAlgorithmFirst", "joseBytesFirst",
        "getSignatureFirst", "installJosefFirst", "jweEncryptionFirst", "jwkTypeFirst",
        "providerRegisteredBeforeFirstTouch",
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

    @JvmStatic fun jwsSignatureCompanionFirst() { JwsAlgorithm.Signature.ES256.identifier shouldBe "ES256"; verify() }
    @JvmStatic fun jwsDataObjectThenAliasFirst() {
        val constant = JwsAlgorithm.Signature.RSA.PS384
        JwsAlgorithm.Signature.PS384 shouldBeSameInstanceAs constant
        verify()
    }
    @JvmStatic fun toJwsAlgorithmFirst() {
        EcdsaAlgorithm(Digest.SHA384).toJwsAlgorithm() shouldBeSameInstanceAs JwsAlgorithm.Signature.EC.ES384
        verify()
    }
    @JvmStatic fun joseBytesFirst() {
        val bytes = ByteArray(256) { 3 }
        RsaSignature(bytes).joseBytes shouldBe bytes
        verify()
    }
    @JvmStatic fun getSignatureFirst() {
        val bytes = ByteArray(64) { 5 }
        JwsRaw.getSignature(JwsAlgorithm.Signature.ES256, bytes).joseBytes shouldBe bytes
        verify()
    }
    @JvmStatic fun installJosefFirst() { Signum.installJosef(); verify() }
    @JvmStatic fun jweEncryptionFirst() { JweEncryption.entries.size shouldBe 6; verify() }
    @JvmStatic fun jwkTypeFirst() { JwkType.entries.size shouldBe 4; verify() }

    /**
     * Documented outcome: a provider registered before the first JOSE lookup is older than the built-in provider,
     * which lazy installation registers afterwards, so the built-in values take precedence.
     */
    @JvmStatic fun providerRegisteredBeforeFirstTouch() {
        val shadow = JwsAlgorithm.Signature("ES256", EcdsaAlgorithm(Digest.SHA256, ECCurve.SECP_256_R_1))
        ServiceLoader.register<JwsSignatureAlgorithmProvider>(object : JwsSignatureAlgorithmProvider {
            override val knownJwsAlgorithms get() = listOf(shadow)
            override fun parseJwsSignature(signatureAlgorithm: SignatureAlgorithm, signature: JwsSignatureValue) = null
        })
        joseCompliantSerializer.decodeFromString(JwsAlgorithm.serializer(), "\"ES256\"") shouldBeSameInstanceAs
                JwsAlgorithm.Signature.EC.ES256
        JwsAlgorithm.Signature.entries.any { it === shadow } shouldBe true
        verify()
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
        for ((alias, constant) in listOf(
            JwsAlgorithm.Signature.ES256 to JwsAlgorithm.Signature.EC.ES256,
            JwsAlgorithm.Signature.ES384 to JwsAlgorithm.Signature.EC.ES384,
            JwsAlgorithm.Signature.ES512 to JwsAlgorithm.Signature.EC.ES512,
            JwsAlgorithm.Signature.PS256 to JwsAlgorithm.Signature.RSA.PS256,
            JwsAlgorithm.Signature.PS384 to JwsAlgorithm.Signature.RSA.PS384,
            JwsAlgorithm.Signature.PS512 to JwsAlgorithm.Signature.RSA.PS512,
            JwsAlgorithm.Signature.RS256 to JwsAlgorithm.Signature.RSA.RS256,
            JwsAlgorithm.Signature.RS384 to JwsAlgorithm.Signature.RSA.RS384,
            JwsAlgorithm.Signature.RS512 to JwsAlgorithm.Signature.RSA.RS512,
            JwsAlgorithm.Signature.NON_JWS_SHA1_WITH_RSA to JwsAlgorithm.Signature.RSA.NON_JWS_SHA1_WITH_RSA,
        )) {
            (alias as Any?) shouldNotBe null
            alias shouldBeSameInstanceAs constant
        }
        JwsAlgorithm.Signature.entries.toList<Any?>() shouldContainAll
                JwsAlgorithm.Signature.EC.entries + JwsAlgorithm.Signature.RSA.entries
        for (entries in listOf<Set<Any?>>(JweEncryption.entries, JwkType.entries)) {
            entries.forEach { it shouldNotBe null }
        }
    }
}
