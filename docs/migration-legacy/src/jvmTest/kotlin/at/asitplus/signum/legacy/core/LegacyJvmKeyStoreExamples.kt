package at.asitplus.signum.legacy.core

import at.asitplus.signum.supreme.os.JKSProvider
import io.kotest.matchers.shouldNotBe
import kotlinx.coroutines.test.runTest
import kotlin.test.Test

class LegacyJvmKeyStoreExamples {
    @Test
    fun jksKeyGeneration() = runTest {
        val provider = JKSProvider.Ephemeral().getOrThrow()
        // --8<-- [start:legacy-keygen-jvm]
        /* (1)! */ val signer = provider.createSigningKey("migration-key") {
            /* (2)! */ ec {
                /* (3)! */ digests = setOf(at.asitplus.signum.indispensable.Digest.SHA256)
            }
        }.getOrThrow()
        // --8<-- [end:legacy-keygen-jvm]
        signer.publicKey shouldNotBe null
    }
}
