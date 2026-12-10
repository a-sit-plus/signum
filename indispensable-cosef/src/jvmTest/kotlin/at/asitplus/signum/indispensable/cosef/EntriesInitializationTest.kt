package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.test.isolatedScenario
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.serialization.builtins.serializer
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

/**
 * COSE constants (and the test-only lists of them, `BuiltInEntries.kt`) must be non-null and consistent with the `indispensable` constants they reference,
 * regardless of which class gets initialized first. Each scenario runs with fresh library globals (see
 * [isolatedScenario]), so its first statement decides the class-initialization order.
 */
val CoseEntriesInitializationTest by matrixSuite {
    data(CoseEntriesInitializationScenarios.all, nameFn = { it }) test { scenario ->
        isolatedScenario(CoseEntriesInitializationScenarios::class.java, scenario)
    }
}

internal object CoseEntriesInitializationScenarios {

    val all = listOf(
        "coseEntriesFirst", "signatureConstantFirst", "signatureEntriesFirst", "symmetricEntriesFirst",
        "dataIntegrityEntriesFirst", "macEntriesFirst", "hashEntriesFirst", "hpkeEntriesFirst", "decodeFirst",
        "toCoseAlgorithmFirst", "coseCurveFirst", "coseKeyFromParsedKeyFirst", "installFirst",
        "signatureCompanionFirst", "coseBytesFirst", "getSignatureFirst", "builtInProviderFirst", "coseKeyTypeFirst",
        "rsaToCoseKeyFirst",
    )

    @JvmStatic fun coseEntriesFirst() { CoseAlgorithm.entries.size shouldBe 42; verify() }
    @JvmStatic fun signatureConstantFirst() {
        CoseAlgorithm.Signature.ESP256.algorithm.shouldBeInstanceOf<EcdsaAlgorithm>()
            .requiredCurve shouldBeSameInstanceAs ECCurve.SECP_256_R_1
        verify()
    }
    @JvmStatic fun signatureEntriesFirst() { CoseAlgorithm.Signature.entries.size shouldNotBe 0; verify() }
    @JvmStatic fun symmetricEntriesFirst() { CoseAlgorithm.Symmetric.entries.size shouldNotBe 0; verify() }
    @JvmStatic fun dataIntegrityEntriesFirst() { CoseAlgorithm.DataIntegrity.entries.size shouldNotBe 0; verify() }
    @JvmStatic fun macEntriesFirst() { CoseAlgorithm.MAC.entries.size shouldBe 5; verify() }
    @JvmStatic fun hashEntriesFirst() { CoseAlgorithm.Hash.entries.size shouldBe 4; verify() }
    @JvmStatic fun hpkeEntriesFirst() { CoseAlgorithm.HPKE.entries.size shouldBe 8; verify() }
    @JvmStatic fun decodeFirst() {
        val cbor = coseCompliantSerializer.encodeToByteArray(Int.serializer(), -51)
        val decoded = coseCompliantSerializer.decodeFromByteArray(CoseAlgorithmSerializer, cbor)
        verify()
        decoded shouldBeSameInstanceAs CoseAlgorithm.Signature.ESP384
    }
    @JvmStatic fun toCoseAlgorithmFirst() {
        val cose = EcdsaAlgorithm.withSHA256.toCoseAlgorithm()
        verify()
        cose shouldBeSameInstanceAs CoseAlgorithm.Signature.ES256
    }
    @JvmStatic fun coseCurveFirst() {
        val curve = CoseEllipticCurve.P384.toEcCurve()
        verify()
        curve shouldBeSameInstanceAs ECCurve.SECP_384_R_1
    }
    @JvmStatic fun coseKeyFromParsedKeyFirst() {
        val jca = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val key = PublicKey.fromAsn1(jca.public.encoded).shouldBeInstanceOf<EcdsaPublicKey>()
        val coseKey = key.toCoseKey()
        verify()
        coseKey.toPublicKey().shouldBeInstanceOf<EcdsaPublicKey>().curve shouldBeSameInstanceAs ECCurve.SECP_256_R_1
    }

    @JvmStatic fun installFirst() { Signum.installCosef(); verify() }
    @JvmStatic fun signatureCompanionFirst() {
        CoseAlgorithm.Signature.Companion.entries.size shouldBe 13
        verify()
    }
    @JvmStatic fun coseBytesFirst() {
        val bytes = EcdsaSignature.fromP1363Bytes(ECCurve.SECP_256_R_1, ByteArray(64) { 1 }).coseBytes
        verify()
        bytes.size shouldBe 64
    }
    @JvmStatic fun getSignatureFirst() {
        val signature = COSE.getSignature(CoseAlgorithm.Signature.ESP256, ByteArray(64) { 1 })
        verify()
        signature.coseBytes shouldBe ByteArray(64) { 1 }
    }
    @JvmStatic fun builtInProviderFirst() {
        IndispensableCoseSignatureAlgorithms.decodeFromCose(-7) shouldBeSameInstanceAs CoseAlgorithm.Signature.ES256
        verify()
    }
    @JvmStatic fun coseKeyTypeFirst() {
        CoseKeyType.EC2.value shouldBe 2
        CoseKeyType.entries.forEach { (it as Any?) shouldNotBe null }
        verify()
    }
    @JvmStatic fun rsaToCoseKeyFirst() {
        val jca = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val key = PublicKey.fromAsn1(jca.public.encoded)
        val coseKey = key.toCoseKey(CoseAlgorithm.Signature.RS256)
        verify()
        coseKey.algorithm shouldBeSameInstanceAs CoseAlgorithm.Signature.RS256
    }

    private fun verify() {
        listOf<Any?>(ECCurve.SECP_256_R_1, ECCurve.SECP_384_R_1, ECCurve.SECP_521_R_1).forEach { it shouldNotBe null }
        for (entries in listOf<Set<Any?>>(
            CoseAlgorithm.entries, CoseAlgorithm.Symmetric.entries, CoseAlgorithm.DataIntegrity.entries,
            CoseAlgorithm.Signature.entries, CoseAlgorithm.MAC.entries, CoseAlgorithm.SymmetricEncryption.entries,
            CoseAlgorithm.Hash.entries, CoseAlgorithm.HPKE.entries, CoseAlgorithm.HPKE_KE.entries,
        )) {
            entries.forEach { it shouldNotBe null }
        }
        CoseAlgorithm.entries.size shouldBe 42
        CoseAlgorithm.Signature.entries.forEach {
            IndispensableCoseSignatureAlgorithms.decodeFromCose(it.coseValue) shouldBeSameInstanceAs it
        }
        CoseKeyType.entries.size shouldBe 4
        CoseKeyOperation.entries.size shouldBe 10
        CoseEllipticCurve.entries.size shouldBe 3
        CoseAlgorithm.Signature.entries.forEach { (it.algorithm as Any?) shouldNotBe null }
        CoseAlgorithm.MAC.entries.forEach { (it.algorithm as Any?) shouldNotBe null }
        CoseAlgorithm.SymmetricEncryption.entries.forEach { (it.algorithm as Any?) shouldNotBe null }
        CoseAlgorithm.Hash.entries.forEach { (it.digest as Any?) shouldNotBe null }
        mapOf(
            CoseAlgorithm.Signature.ESP256 to ECCurve.SECP_256_R_1,
            CoseAlgorithm.Signature.ESP384 to ECCurve.SECP_384_R_1,
            CoseAlgorithm.Signature.ESP512 to ECCurve.SECP_521_R_1,
        ).forEach { (alg, curve) ->
            alg.algorithm.shouldBeInstanceOf<EcdsaAlgorithm>().requiredCurve shouldBeSameInstanceAs curve
        }
        CoseEllipticCurve.P256.toEcCurve() shouldBeSameInstanceAs ECCurve.SECP_256_R_1
    }
}
