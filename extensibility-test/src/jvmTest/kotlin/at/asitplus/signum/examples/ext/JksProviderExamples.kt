package at.asitplus.signum.examples.ext

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.SelfAttestation
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.signum.supreme.os.JKSProvider
import at.asitplus.signum.supreme.os.JKSSigner
import at.asitplus.signum.supreme.os.JKSSignerConfiguration
import at.asitplus.signum.supreme.os.JKSSigningKeyConfiguration
import at.asitplus.signum.supreme.os.JavaKeyStoreOperationsProvider
import at.asitplus.signum.supreme.os.SupremeJKSOperationsProvider
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe
import java.security.PrivateKey

// --8<-- [start:ext-keystore-jks]
class RecordingJksProvider : JavaKeyStoreOperationsProvider { /* (1)! */
    val created = mutableListOf<SignatureAlgorithm>()
    val loaded = mutableListOf<String>()

    override fun createKeyPair(config: JKSSigningKeyConfiguration) =
        SupremeJKSOperationsProvider.createKeyPair(config)?.also { (algorithm, _) -> created += algorithm } /* (2)! */

    override fun getJKSSigner(
        jcaPrivateKey: PrivateKey, alias: String, config: JKSSignerConfiguration, attestation: SelfAttestation,
    ): JKSSigner? =
        SupremeJKSOperationsProvider.getJKSSigner(jcaPrivateKey, alias, config, attestation)?.also { loaded += alias }
}
// --8<-- [end:ext-keystore-jks]

val JksProviderExamples by testSuite {
    test("ext-keystore-jks: a Java key store operations provider sees key creation and signer loading") {
        Signum.installSupreme()
        val recorder = RecordingJksProvider()
        // --8<-- [start:ext-keystore-jks-register]
        ServiceLoader.register<JavaKeyStoreOperationsProvider>(recorder)
        // --8<-- [end:ext-keystore-jks-register]
        // --8<-- [start:ext-keystore-jks-use]
        val keystore = JKSProvider.Ephemeral()
        val created = keystore.createSigningKey("example") { ec { } } /* (1)! */
        val loaded = keystore.getSignerForKey("example") /* (2)! */

        val signature = loaded.sign("signed through a recorded provider".encodeToByteArray()).signature
        // --8<-- [end:ext-keystore-jks-use]
        recorder.created shouldBe listOf(EcdsaAlgorithm.withSHA256)
        recorder.loaded shouldBe listOf("example", "example")
        loaded.alias shouldBe "example"
        loaded.publicKey shouldBe created.publicKey
        loaded.signatureAlgorithm.verifierFor(loaded.publicKey)
            .verify("signed through a recorded provider".encodeToByteArray(), signature)
    }
}
