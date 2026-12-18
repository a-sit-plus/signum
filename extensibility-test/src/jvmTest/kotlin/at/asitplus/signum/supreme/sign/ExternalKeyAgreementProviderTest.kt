package at.asitplus.signum.supreme.sign

import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.EphemeralSignerConfiguration
import at.asitplus.signum.dsl.InMemorySignerConfiguration
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.agree.KeyAgreementPrivateValue
import at.asitplus.signum.indispensable.agree.KeyAgreementPublicValue
import at.asitplus.signum.indispensable.agree.UsableECDHPrivateValue
import at.asitplus.signum.indispensable.agree.keyAgreement
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.supreme.agree.Ephemeral
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.toBigInteger
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.withContext
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext

/** Arms [AgreementKeysProvider] for one coroutine, so that concurrently running suites never see its signers. */
private class AgreementArm(
    val ephemeral: Signer.WithExportableKey? = null,
    val forKey: Signer.WithExportableKey? = null,
) : AbstractCoroutineContextElement(Key) {
    companion object Key : CoroutineContext.Key<AgreementArm>
}

/** Inert unless armed through [AgreementArm]. */
private object AgreementKeysProvider : InMemoryKeysProvider {
    override suspend fun makeEphemeralSigner(config: EphemeralSignerConfiguration) =
        currentCoroutineContext()[AgreementArm]?.ephemeral
    override suspend fun createSignerForKey(
        algorithm: SignatureAlgorithm, privateKey: PrivateKey.WithPublicKey, config: InMemorySignerConfiguration
    ) = currentCoroutineContext()[AgreementArm]?.forKey
}

/** Has the ECDH marker, but cannot perform key agreement. */
private class SigningOnlyEcdh(real: Signer.WithExportableKey) : Signer.WithExportableKey by real,
    KeyAgreementPrivateValue.ECDH {
    override val publicValue: KeyAgreementPublicValue.ECDH = real.publicKey as EcdsaPublicKey
}

/** Can perform key agreement, but is not an [ECDSASigner]. */
private class AgreementCapableSigner(private val real: ExportableECDSASigner) : Signer.WithExportableKey by real,
    UsableECDHPrivateValue {
    var used = false
    override val publicValue: KeyAgreementPublicValue.ECDH = real.publicKey
    override suspend fun keyAgreement(publicValue: KeyAgreementPublicValue.ECDH): ByteArray {
        used = true
        return real.keyAgreement(publicValue)
    }
}

val ExternalKeyAgreementProviderTest by matrixSuite {
    Signum.installSupreme()
    // Registered exactly once per JVM, while the suite is built: the registry is not safe for registration during
    // concurrent lookups. The provider is inert unless a test arms it.
    ServiceLoader.register<InMemoryKeysProvider>(AgreementKeysProvider)

    "ephemeral ECDH skips providers whose keys cannot perform key agreement" {
        val real = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }
        val peer = (real as ECDSASigner).publicKey
        withContext(AgreementArm(ephemeral = SigningOnlyEcdh(real))) {
            val value = KeyAgreementPrivateValue.ECDH.Ephemeral().shouldBeInstanceOf<UsableECDHPrivateValue>()
            value.keyAgreement(peer).size shouldBe 32
        }
    }

    "private-key ECDH accepts any agreement-capable signer from a provider" {
        val priv = EcdsaPrivateKey.WithPublicKey(11.toBigInteger(), ECCurve.SECP_256_R_1)
        val peerPriv = EcdsaPrivateKey.WithPublicKey(13.toBigInteger(), ECCurve.SECP_256_R_1)
        val expected = (peerPriv as KeyAgreementPrivateValue).keyAgreement(priv.publicKey)
        val capable = AgreementCapableSigner(EcdsaAlgorithm.withSHA256.signerFor(priv) as ExportableECDSASigner)
        withContext(AgreementArm(forKey = capable)) {
            (priv as KeyAgreementPrivateValue).keyAgreement(peerPriv.publicKey) shouldBe expected
        }
        capable.used shouldBe true
    }
}
