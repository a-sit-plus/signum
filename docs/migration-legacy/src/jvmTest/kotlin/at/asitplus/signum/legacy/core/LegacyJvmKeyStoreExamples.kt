package at.asitplus.signum.legacy.core

import at.asitplus.signum.indispensable.Digest
import at.asitplus.signum.indispensable.RSAPadding
import at.asitplus.signum.supreme.os.JKSProvider
import io.kotest.matchers.shouldBe
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.time.Duration.Companion.days

class LegacyJvmKeyStoreExamples {
    @Test
    fun jksKeyGeneration() = runTest {
        val provider = JKSProvider.Ephemeral().getOrThrow()
        // --8<-- [start:legacy-keygen-jvm]
        /* (1)! */ val ecSigner = provider.createSigningKey("my-ec-key") {
            /* (2)! */ ec {
                /* (3)! */ digests = setOf(Digest.SHA256)
            }
            /* (4)! */ privateKeyPassword = "key password".toCharArray()
            /* (5)! */ certificateValidityPeriod = 90.days
        }.getOrThrow()

        val rsaSigner = provider.createSigningKey("my-rsa-key") {
            /* (6)! */ rsa {
                bits = 2048
                digests = setOf(Digest.SHA256)
                paddings = setOf(RSAPadding.PSS)
            }
        }.getOrThrow()
        // --8<-- [end:legacy-keygen-jvm]
        ecSigner.alias shouldBe "my-ec-key"
        rsaSigner.alias shouldBe "my-rsa-key"
    }
}
