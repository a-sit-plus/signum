package at.asitplus.signum.legacy.core

import at.asitplus.signum.indispensable.Digest
import at.asitplus.signum.indispensable.RSAPadding
import at.asitplus.signum.supreme.os.JKSProvider
import io.kotest.matchers.shouldBe
import kotlinx.coroutines.test.runTest
import java.nio.file.Files
import java.security.KeyStore
import kotlin.test.Test
import kotlin.time.Duration.Companion.days

class LegacyJvmKeyStoreExamples {
    @Test
    fun jksKeyGeneration() = runTest {
        // an empty PKCS#12 key store on disk, as an application would already have one
        val keystorePath = Files.createTempDirectory("signum-legacy-jks").resolve("keys.p12")
        Files.newOutputStream(keystorePath).use {
            KeyStore.getInstance("PKCS12").apply { load(null) }.store(it, "keystore password".toCharArray())
        }
        try {
            // --8<-- [start:legacy-keygen-jvm]
        /* (1)! */ val provider = JKSProvider {
            /* (2)! */ file {
                    file = keystorePath
                    password = "keystore password".toCharArray()
                }
            }.getOrThrow()

        /* (3)! */ val ecSigner = provider.createSigningKey("my-ec-key") {
            /* (4)! */ ec {
                /* (5)! */ digests = setOf(Digest.SHA256)
                }
            /* (6)! */ privateKeyPassword = "key password".toCharArray()
            /* (7)! */ certificateValidityPeriod = 90.days
            }.getOrThrow()

            val rsaSigner = provider.createSigningKey("my-rsa-key") {
            /* (8)! */ rsa {
                    bits = 2048
                    digests = setOf(Digest.SHA256)
                    paddings = setOf(RSAPadding.PSS)
                }
            }.getOrThrow()

        /* (9)! */ val loaded = JKSProvider {
                file {
                    file = keystorePath
                    password = "keystore password".toCharArray()
                }
            }.getOrThrow().getSignerForKey("my-ec-key") {
                privateKeyPassword = "key password".toCharArray()
            }.getOrThrow()
            // --8<-- [end:legacy-keygen-jvm]
            ecSigner.alias shouldBe "my-ec-key"
            rsaSigner.alias shouldBe "my-rsa-key"
            loaded.publicKey shouldBe ecSigner.publicKey
        } finally {
            Files.deleteIfExists(keystorePath)
            Files.deleteIfExists(keystorePath.parent)
        }
    }
}
