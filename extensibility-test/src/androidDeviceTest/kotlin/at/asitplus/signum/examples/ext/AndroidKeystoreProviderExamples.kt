package at.asitplus.signum.examples.ext

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.DSL
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.parseJCASignature
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.signum.supreme.os.AndroidKeyStoreOperationsProvider
import at.asitplus.signum.supreme.os.AndroidKeyStoreProvider
import at.asitplus.signum.supreme.os.AndroidKeystoreSigner
import at.asitplus.signum.dsl.AndroidSignerConfiguration
import at.asitplus.signum.dsl.AndroidSigningKeyConfiguration
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import java.security.PrivateKey
import java.security.spec.ECGenParameterSpec
import java.util.UUID

// --8<-- [start:ext-keystore-android]
    class ExampleKeyConfiguration : DSL.Data()

/* (1)! */ val AndroidSigningKeyConfiguration.exampleKey get() =
        _algSpecific.option("EXAMPLE_KEY", ::ExampleKeyConfiguration)

    object ExampleAndroidProvider : AndroidKeyStoreOperationsProvider {
        override fun initKeyGenSpec(
            alias: String, config: AndroidSigningKeyConfiguration,
        ): Pair<String, KeyGenParameterSpec.Builder>? {
        /* (2)! */ if (config.exampleKey.v == null) return null
        /* (3)! */ val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
            return KeyProperties.KEY_ALGORITHM_EC to spec
        }

        override fun getAndroidKeystoreSigner(
            jcaPrivateKey: PrivateKey, alias: String, keyInfo: KeyInfo, config: AndroidSignerConfiguration,
            publicKey: PublicKey, attestation: AndroidKeystoreAttestation?,
        ): AndroidKeystoreSigner? {
        /* (4)! */ if (!alias.startsWith("example-") || publicKey !is EcdsaPublicKey) return null
            return object : AndroidKeystoreSigner(jcaPrivateKey, alias, keyInfo, "SHA256withECDSA", config, attestation) {
                override val publicKey = publicKey
                override val signatureAlgorithm = EcdsaAlgorithm(Digest.SHA256, publicKey.curve)
                override fun parseSignatureFromJca(jcaSig: ByteArray) = signatureAlgorithm.parseJCASignature(jcaSig)
            }
        }
    }
// --8<-- [end:ext-keystore-android]

val AndroidKeystoreProviderExamples by testSuite {
    test("ext-keystore-android: a custom Android Keystore operations provider generates and loads keys") {
        Signum.installSupreme()
        // --8<-- [start:ext-keystore-android-register]
        ServiceLoader.register<AndroidKeyStoreOperationsProvider>(ExampleAndroidProvider)
        // --8<-- [end:ext-keystore-android-register]
        val alias = "example-" + UUID.randomUUID()
        try {
            // --8<-- [start:ext-keystore-android-use]
        /* (1)! */ val created = AndroidKeyStoreProvider.createSigningKey(alias) { exampleKey {} }
        /* (2)! */ val loaded = AndroidKeyStoreProvider.getSignerForKey(alias)

            val data = byteArrayOf(4, 5, 6)
            val signature = loaded.sign(data).signature
            // --8<-- [end:ext-keystore-android-use]
            created.shouldBeInstanceOf<AndroidKeystoreSigner>()
            (created is AndroidKeystoreSigner.ECDSA) shouldBe false
            (loaded is AndroidKeystoreSigner.ECDSA) shouldBe false
            loaded.publicKey shouldBe created.publicKey
            created.keyInfo.keySize shouldBe 256
            loaded.signatureAlgorithm.verifierFor(loaded.publicKey).verify(data, signature) shouldBe
                    SignatureVerifier.Success
        } finally {
            AndroidKeyStoreProvider.deleteSigningKey(alias)
        }
    }
}
