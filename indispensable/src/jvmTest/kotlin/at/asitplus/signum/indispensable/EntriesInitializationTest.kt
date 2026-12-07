package at.asitplus.signum.indispensable

import at.asitplus.awesn1.KnownOIDs
import at.asitplus.awesn1.secp384r1
import at.asitplus.signum.HazardousMaterials
import at.asitplus.signum.indispensable.asymmetric.RSAPadding
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.symmetric.BlockCipher
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.symmetric.authTagSize
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.test.isolatedScenario
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

/**
 * Companion constants and `entries` of every type touched by the `Enumeration`/`entries` refactor must be non-null,
 * complete and identity-consistent regardless of which class gets initialized first. Each scenario runs with fresh
 * library globals (see [isolatedScenario]), so its first statement decides the class-initialization order.
 *
 * Same pattern as [CurveConstantInitializationTest]: a JVM class-initialization cycle silently yields `null` for a
 * constant read while its owner is still initializing, and that `null` sticks for the rest of the process.
 */
val EntriesInitializationTest by matrixSuite {
    for (scenario in EntriesInitializationScenarios.all) {
        test(scenario) { isolatedScenario(EntriesInitializationScenarios::class.java, scenario) }
    }
}

@OptIn(HazardousMaterials::class)
internal object EntriesInitializationScenarios {

    val all = listOf(
        // curves
        "curveEntriesFirst", "curveWithOidFirst", "curveIsBuiltInOnParsedKeyFirst", "curveIosLengthFirst",
        // signature algorithms
        "signatureEntriesFirst", "ecdsaPresetFirst", "rsaPresetFirst", "ecdsaEntriesFirst", "rsaEntriesFirst",
        "signatureDecodeFirst", "ecdsaWithRequiredCurveFirst",
        // digests
        "digestAliasFirst", "digestEntriesFirst", "wellKnownDigestEntriesFirst", "wellKnownDigestConstantFirst", "digestDecodeFirst",
        "digestSubclassFirst",
        // RSA padding
        "rsaPaddingEntriesFirst", "rsaPaddingConstantFirst", "rsaPaddingFromStringFirst",
        // symmetric
        "symmetricEntriesFirst", "aesDefinitionEntriesFirst", "aesConcreteAlgorithmFirst", "aesViewFirst",
        "aesCbcEntriesFirst", "aesHmacEntriesFirst", "aesWrapEntriesFirst", "chaChaFirst",
        "freshAesDefinitionFirst", "aesBlockSizeFirst",
        "modeConstantFirst", "modeEntriesFirst", "modeOfConcreteAlgorithmFirst",
    )

    // ---------- curves ----------

    @JvmStatic fun curveEntriesFirst() {
        ECCurve.entries.size shouldBe 3
        verifyCurves()
    }

    @JvmStatic fun curveWithOidFirst() {
        val curve = ECCurve.withOid(KnownOIDs.secp384r1)
        verifyCurves()
        curve shouldBeSameInstanceAs ECCurve.SECP_384_R_1
    }

    @JvmStatic fun curveIsBuiltInOnParsedKeyFirst() {
        val key = parseP256Key()
        key.curve.isBuiltIn shouldBe true
        verifyCurves()
        key.curve shouldBeSameInstanceAs ECCurve.SECP_256_R_1
    }

    @JvmStatic fun curveIosLengthFirst() {
        val curve = ECCurve.fromIosEncodedPublicKeyLength(97)
        verifyCurves()
        curve shouldBeSameInstanceAs ECCurve.SECP_384_R_1
    }

    private fun verifyCurves() {
        val constants = listOf<Any?>(ECCurve.SECP_256_R_1, ECCurve.SECP_384_R_1, ECCurve.SECP_521_R_1)
        constants.forEach { it shouldNotBe null }
        ECCurve.entries.forEach { (it as Any?) shouldNotBe null }
        ECCurve.entries.toList<Any?>() shouldContainExactly constants
        ECCurve.SECP_256_R_1.nativeDigest shouldBe Digest.SHA256
    }

    // ---------- signature algorithms ----------

    @JvmStatic fun signatureEntriesFirst() { SignatureAlgorithm.entries.size shouldBe 9; verifySignatures() }
    @JvmStatic fun ecdsaPresetFirst() { (EcdsaAlgorithm.withSHA256 as Any?) shouldNotBe null; verifySignatures() }
    @JvmStatic fun rsaPresetFirst() { (RsaAlgorithm.withSHA256andPSSPadding as Any?) shouldNotBe null; verifySignatures() }
    @JvmStatic fun ecdsaEntriesFirst() { EcdsaAlgorithm.entries.size shouldBe 3; verifySignatures() }
    @JvmStatic fun rsaEntriesFirst() { RsaAlgorithm.entries.size shouldBe 6; verifySignatures() }

    @JvmStatic fun signatureDecodeFirst() {
        // DER AlgorithmIdentifier { ecdsa-with-SHA256 }
        val decoded = SignatureAlgorithm.fromAsn1(byteArrayOf(0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86.toByte(), 0x48,
            0xCE.toByte(), 0x3D, 0x04, 0x03, 0x02))
        verifySignatures()
        decoded shouldBe EcdsaAlgorithm.withSHA256
    }

    @JvmStatic fun ecdsaWithRequiredCurveFirst() {
        val alg = EcdsaAlgorithm(Digest.SHA256, ECCurve.SECP_256_R_1)
        (alg.requiredCurve as Any?) shouldNotBe null
        verifySignatures()
        verifyCurves()
    }

    private fun verifySignatures() {
        val ecdsa = listOf<Any?>(EcdsaAlgorithm.withSHA256, EcdsaAlgorithm.withSHA384, EcdsaAlgorithm.withSHA512)
        val rsa = listOf<Any?>(
            RsaAlgorithm.withSHA256andPKCS1Padding, RsaAlgorithm.withSHA384andPKCS1Padding,
            RsaAlgorithm.withSHA512andPKCS1Padding, RsaAlgorithm.withSHA256andPSSPadding,
            RsaAlgorithm.withSHA384andPSSPadding, RsaAlgorithm.withSHA512andPSSPadding,
        )
        (ecdsa + rsa).forEach { it shouldNotBe null }
        SignatureAlgorithm.entries.forEach { (it as Any?) shouldNotBe null }
        SignatureAlgorithm.entries.toList<Any?>() shouldContainExactly ecdsa + rsa
        EcdsaAlgorithm.entries.toList<Any?>() shouldContainExactly ecdsa
        RsaAlgorithm.entries.toList<Any?>() shouldContainExactly rsa
        EcdsaAlgorithm.withSHA256.digest shouldBe Digest.SHA256
        verifyDigests()
    }

    // ---------- digests ----------

    @JvmStatic fun digestAliasFirst() { (Digest.SHA384 as Any?) shouldNotBe null; verifyDigests() }
    @JvmStatic fun digestEntriesFirst() { Digest.entries.size shouldBe 4; verifyDigests() }
    @JvmStatic fun wellKnownDigestEntriesFirst() { WellKnownDigest.entries.size shouldBe 4; verifyDigests() }
    @JvmStatic fun wellKnownDigestConstantFirst() { (WellKnownDigest.SHA512 as Any?) shouldNotBe null; verifyDigests() }
    @JvmStatic fun digestSubclassFirst() { WellKnownDigest.SHA256() shouldBe WellKnownDigest.SHA256; verifyDigests() }

    @JvmStatic fun digestDecodeFirst() {
        // DER AlgorithmIdentifier { id-sha256 }
        val decoded = Digest.fromAsn1(byteArrayOf(0x30, 0x0B, 0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65,
            0x03, 0x04, 0x02, 0x01))
        verifyDigests()
        decoded shouldBe Digest.SHA256
    }

    private fun verifyDigests() {
        val constants = listOf<Any?>(WellKnownDigest.SHA1, WellKnownDigest.SHA256, WellKnownDigest.SHA384, WellKnownDigest.SHA512)
        constants.forEach { it shouldNotBe null }
        listOf<Any?>(Digest.SHA1, Digest.SHA256, Digest.SHA384, Digest.SHA512) shouldContainExactly constants
        WellKnownDigest.entries.toList<Any?>() shouldContainExactly constants
        Digest.entries.toList<Any?>() shouldContainExactly constants
    }

    // ---------- RSA padding ----------

    @JvmStatic fun rsaPaddingEntriesFirst() { RSAPadding.entries.size shouldBe 6; verifyRsaPadding() }
    @JvmStatic fun rsaPaddingConstantFirst() { (RSAPadding.OAEP.SHA256 as Any?) shouldNotBe null; verifyRsaPadding() }
    @JvmStatic fun rsaPaddingFromStringFirst() { (RSAPadding.fromString("PKCS1") as Any?) shouldNotBe null; verifyRsaPadding() }

    private fun verifyRsaPadding() {
        val constants = listOf<Any?>(RSAPadding.PKCS1, RSAPadding.NONE, RSAPadding.OAEP.SHA1, RSAPadding.OAEP.SHA256,
            RSAPadding.OAEP.SHA384, RSAPadding.OAEP.SHA512)
        constants.forEach { it shouldNotBe null }
        RSAPadding.entries.toList<Any?>() shouldContainExactly constants
    }

    // ---------- symmetric ----------

    @JvmStatic fun symmetricEntriesFirst() { SymmetricEncryptionAlgorithm.entries.size shouldBe 28; verifySymmetric() }
    @JvmStatic fun aesDefinitionEntriesFirst() { SymmetricEncryptionAlgorithm.AES_192.entries.size shouldBe 9; verifySymmetric() }
    @JvmStatic fun aesConcreteAlgorithmFirst() { (SymmetricEncryptionAlgorithm.AES_256.GCM as Any?) shouldNotBe null; verifySymmetric() }
    @JvmStatic fun aesViewFirst() { SymmetricEncryptionAlgorithm.AES.entries.size shouldBe 27; verifySymmetric() }
    @JvmStatic fun aesCbcEntriesFirst() { SymmetricEncryptionAlgorithm.AES_128.CBC.entries.size shouldBe 5; verifySymmetric() }
    @JvmStatic fun aesHmacEntriesFirst() { SymmetricEncryptionAlgorithm.AES_128.CBC.HMAC.entries.size shouldBe 4; verifySymmetric() }
    @JvmStatic fun aesWrapEntriesFirst() { SymmetricEncryptionAlgorithm.AES_256.WRAP.entries.size shouldBe 1; verifySymmetric() }
    @JvmStatic fun chaChaFirst() { (SymmetricEncryptionAlgorithm.ChaCha20Poly1305 as Any?) shouldNotBe null; verifySymmetric() }
    @JvmStatic fun freshAesDefinitionFirst() {
        // Constructing an AES algorithm initializes `AES` before the companion that holds the global constants.
        val fresh = SymmetricEncryptionAlgorithm.Companion.AESDefinition(128.bit)
        fresh.GCM.authenticationTagSize shouldBe 128.bit
        verifySymmetric()
        fresh.entries.none { it in SymmetricEncryptionAlgorithm.AES_128.entries } shouldBe true
    }
    @JvmStatic fun aesBlockSizeFirst() { SymmetricEncryptionAlgorithm.AES.blockSize shouldBe 128.bit; verifySymmetric() }
    @JvmStatic fun modeConstantFirst() { (BlockCipher.ModeOfOperation.CBC as Any?) shouldNotBe null; verifySymmetric() }
    @JvmStatic fun modeEntriesFirst() { BlockCipher.ModeOfOperation.entries.size shouldBe 3; verifySymmetric() }
    @JvmStatic fun modeOfConcreteAlgorithmFirst() {
        SymmetricEncryptionAlgorithm.AES_128.ECB.mode shouldBeSameInstanceAs BlockCipher.ModeOfOperation.ECB
        verifySymmetric()
    }

    private fun aes(def: SymmetricEncryptionAlgorithm.Companion.AESDefinition) = listOf<Any?>(
        def.GCM, def.ECB, def.ECB_NOPADDING, def.CBC.PLAIN,
        def.CBC.HMAC.SHA_256, def.CBC.HMAC.SHA_384, def.CBC.HMAC.SHA_512, def.CBC.HMAC.SHA_1,
        def.WRAP.RFC3394,
    )

    private fun verifySymmetric() {
        val defs = listOf(SymmetricEncryptionAlgorithm.AES_128, SymmetricEncryptionAlgorithm.AES_192, SymmetricEncryptionAlgorithm.AES_256)
        defs.forEach { (it as Any?) shouldNotBe null }
        val allAes = defs.flatMap(::aes)
        val all = listOf<Any?>(SymmetricEncryptionAlgorithm.ChaCha20Poly1305) + allAes
        all.forEach { it shouldNotBe null }
        SymmetricEncryptionAlgorithm.entries.toList<Any?>() shouldContainExactly all
        SymmetricEncryptionAlgorithm.AES.entries.toList<Any?>() shouldContainExactly allAes
        for (def in defs) {
            def.entries.toList<Any?>() shouldContainExactly aes(def)
            def.WRAP.entries.toList<Any?>() shouldContainExactly listOf(def.WRAP.RFC3394)
            def.CBC.entries.toList<Any?>() shouldContainExactly listOf(def.CBC.PLAIN, def.CBC.HMAC.SHA_256,
                def.CBC.HMAC.SHA_384, def.CBC.HMAC.SHA_512, def.CBC.HMAC.SHA_1)
            def.CBC.HMAC.entries.toList<Any?>() shouldContainExactly listOf(def.CBC.HMAC.SHA_256,
                def.CBC.HMAC.SHA_384, def.CBC.HMAC.SHA_512, def.CBC.HMAC.SHA_1)
        }
        for (def in defs) {
            aes(def).forEach { (it as SymmetricEncryptionAlgorithm.AES<*, *>).blockSize shouldBe 128.bit }
            def.GCM.authenticationTagSize shouldBe 128.bit
            def.GCM.authTagSize shouldBe 128.bit
        }
        val modes = listOf<Any?>(BlockCipher.ModeOfOperation.GCM, BlockCipher.ModeOfOperation.CBC, BlockCipher.ModeOfOperation.ECB)
        modes.forEach { it shouldNotBe null }
        BlockCipher.ModeOfOperation.entries.toSet<Any?>() shouldBe modes.toSet()
    }

    private fun parseP256Key(): EcdsaPublicKey {
        val jca = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        return PublicKey.fromAsn1(jca.public.encoded).shouldBeInstanceOf<EcdsaPublicKey>()
    }
}
