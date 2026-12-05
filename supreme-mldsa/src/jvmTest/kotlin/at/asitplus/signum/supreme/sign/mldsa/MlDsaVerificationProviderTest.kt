package at.asitplus.signum.supreme.sign.mldsa

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.JCAProviderRef
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupremeMlDsa
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.coroutines.runBlocking
import java.security.Provider
import java.security.Security

/**
 * A stand-in for a platform provider (Conscrypt on Android 17+, `SUN` on JDK 24+): Bouncy Castle's ML-DSA
 * implementation under a provider that is not Bouncy Castle. Never registered with [Security].
 */
private class FakePlatformProvider : Provider("FakePlatform", "1.0", "ML-DSA for tests") {
    init {
        MlDsaParameterSet.entries.map { it.jcaName }.plus("ML-DSA").forEach { name ->
            listOf("KeyFactory", "Signature").forEach { type ->
                val bc = mlDsaBouncyCastleProvider.getService(type, name)
                if (bc != null) putService(Service(this, type, name, bc.className, null, null))
            }
        }
    }
}

/** Whether the running JDK (or Android) registers ML-DSA in a provider that is not Bouncy Castle. */
private val platformHasMlDsa: Boolean
    get() = Security.getProviders().any { !it.isBouncyCastle() && it.getService("Signature", "ML-DSA-65") != null }

val MlDsaVerificationProviderTest by matrixSuite {
    Signum.installSupremeMlDsa()
    val message = "signum ml-dsa platform-first verification".encodeToByteArray()

    data("verification", MlDsaParameterSet.entries, nameFn = { it.jcaName }) - { set ->
        val (signer, signature) = runBlocking {
            Signer.Ephemeral { mlDsa { parameterSet = set } }.let { it to it.sign(message).signature as MlDsaSignature }
        }
        val publicKey = signer.publicKey as MlDsaPublicKey

        "succeeds with the provider the verifier selects" {
            signer.signatureAlgorithm.verifierFor(publicKey).verify(message, signature) shouldBe SignatureVerifier.Success
        }

        "uses the platform's ML-DSA where the platform has one, Bouncy Castle otherwise" {
            val verifier = signer.signatureAlgorithm.verifierFor(publicKey).shouldBeInstanceOf<MlDsaJcaVerifier>()
            verifier.jcaProvider.isBouncyCastle() shouldBe !platformHasMlDsa
        }

        "prefers a non-Bouncy-Castle provider offering ML-DSA" {
            val platform = FakePlatformProvider()
            val selection = selectMlDsaVerification(publicKey, JCAProviderRef.None) { listOf(platform) }
            selection.provider shouldBeSameInstanceAs platform
            selection.newSignature().run {
                initVerify(selection.key)
                update(message)
                verify(signature.rawBytes)
            } shouldBe true
        }

        "skips Bouncy Castle providers among the candidates" {
            val selection = selectMlDsaVerification(publicKey, JCAProviderRef.None) {
                listOf(org.bouncycastle.jce.provider.BouncyCastleProvider())
            }
            selection.provider shouldBeSameInstanceAs mlDsaBouncyCastleProvider
        }

        "falls back to Bouncy Castle without a platform ML-DSA" {
            selectMlDsaVerification(publicKey, JCAProviderRef.None) { emptyList() }
                .provider shouldBeSameInstanceAs mlDsaBouncyCastleProvider
        }
    }
}
