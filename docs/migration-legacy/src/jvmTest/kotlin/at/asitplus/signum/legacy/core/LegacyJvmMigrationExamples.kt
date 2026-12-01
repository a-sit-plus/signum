package at.asitplus.signum.legacy.core

import at.asitplus.KmmResult
import at.asitplus.signum.indispensable.SignatureAlgorithm
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.supreme.SignatureResult
import at.asitplus.signum.supreme.sign.Signer
import at.asitplus.signum.supreme.sign.Verifier
import at.asitplus.signum.supreme.sign.verifierFor
import at.asitplus.signum.supreme.sign.verify
import io.kotest.matchers.shouldBe
import kotlinx.coroutines.test.runTest
import kotlin.test.Test

class LegacyJvmMigrationExamples {
    @Test
    fun noMoreKmmResult() = runTest {
        val signer = Signer.Ephemeral { ec { } }.getOrThrow()
        val key = signer.publicKey
        val algorithm: SignatureAlgorithm = signer.signatureAlgorithm
        val data = "verify this".encodeToByteArray()
        val signature = (signer.sign(data) as SignatureResult.Success<*>).signature

        // --8<-- [start:legacy-kmmresult]
        /* (1)! */ val jcaKey = key.toJcaPublicKey().getOrThrow()
        /* (2)! */ val verifier = algorithm.verifierFor(key).getOrThrow()
        /* (3)! */ val result: KmmResult<Verifier.Success> = verifier.verify(data, signature)
        // --8<-- [end:legacy-kmmresult]

        jcaKey.algorithm shouldBe "EC"
        result.getOrThrow() shouldBe Verifier.Success
    }
}
