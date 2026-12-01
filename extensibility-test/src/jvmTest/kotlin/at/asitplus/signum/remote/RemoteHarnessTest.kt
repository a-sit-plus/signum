package at.asitplus.signum.remote

import at.asitplus.signum.ProviderOperationFailed
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.mac.mac
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.signerFor
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldNotBeInstanceOf
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import java.security.MessageDigest
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** The harness itself works: armed operations go to the fake HSM, unarmed ones to Supreme's built-ins. */
val RemoteHarnessTest by matrixSuite {
    RemoteProviders.install()

    "armed ephemeral signer is remote, and its signatures verify both remotely and locally" {
        RemoteHsm().use { hsm ->
            hsm.armed {
                val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }
                signer.shouldBeInstanceOf<RemoteEcdsaSigner>()
                val data = "hello remote".encodeToByteArray()
                val sig = signer.sign(data).signature
                signer.makeVerifier().shouldBeInstanceOf<RemoteEcdsaVerifier>().verify(data, sig)
                hsm.keysCreated.get() shouldBe 1
            }
        }
    }

    "unarmed lookups never reach the HSM" {
        RemoteHsm().use { hsm ->
            Signer.Ephemeral { ec { } }.shouldNotBeInstanceOf<RemoteEcdsaSigner>()
            hsm.log.size shouldBe 0
        }
    }

    "remote digest and HMAC match the JCA" {
        RemoteHsm().use { hsm ->
            val data = ByteArray(1000) { it.toByte() }
            hsm.armed { Digest.SHA256.digest(data) } shouldBe MessageDigest.getInstance("SHA-256").digest(data)
            val key = ByteArray(32) { 7 }
            hsm.armed { HMAC.SHA256.mac(key, data) } shouldBe
                javax.crypto.Mac.getInstance("HmacSHA256").run { init(javax.crypto.spec.SecretKeySpec(key, "HmacSHA256")); doFinal(data) }
            hsm.ops() shouldBe listOf("digest", "hmac")
        }
    }

    @OptIn(SecretExposure::class)
    "import sends the private key to the server; export brings it back" {
        RemoteHsm().use { hsm ->
            val local = Signer.Ephemeral { ec { } } as Signer.WithExportableKey
            val priv = local.exportPrivateKey()
            val remote = hsm.armed { EcdsaAlgorithm.withSHA256.signerFor(priv) }
            remote.shouldBeInstanceOf<RemoteEcdsaSigner>()
            hsm.log.single().receivedPrivateKey shouldBe true
            (remote.exportPrivateKey() == priv) shouldBe true
        }
    }

    "concurrent tests with separate HSMs stay separate" {
        coroutineScope {
            val a = RemoteHsm(); val b = RemoteHsm()
            listOf(a, b).map { hsm -> async { hsm.armed { Signer.Ephemeral { ec { } } } } }.forEach { it.await() }
            a.keysCreated.get() shouldBe 1
            b.keysCreated.get() shouldBe 1
            a.close(); b.close()
        }
    }

    "a remote signature verifies with the built-in verifier" {
        RemoteHsm().use { hsm ->
            val signer = hsm.armed { Signer.Ephemeral { ec { } } }
            val data = byteArrayOf(1, 2, 3)
            val sig = signer.sign(data).signature // signer keeps its HSM; no arming needed
            val verifier = signer.signatureAlgorithm.verifierFor(signer.publicKey)
            verifier.shouldNotBeInstanceOf<RemoteEcdsaVerifier>()
            verifier.verify(data, sig)
            hsm.ops() shouldBe listOf("generate", "sign")
        }
    }

    "a late decline: the server takes the data, answers unsupported, and the provider returns null or throws" {
        RemoteHsm().use { hsm ->
            val data = byteArrayOf(1, 2, 3)
            hsm.inject("digest", RemoteHsm.Fault.Unsupported, RemoteHsm.Fault.Unsupported)
            hsm.armed { RemoteDigestProvider.doDigest(Digest.SHA256, sequenceOf(data)) }.shouldBeNull()
            hsm.lateDeclineThrows = true
            shouldThrow<UnsupportedCryptoException> { hsm.armed { RemoteDigestProvider.doDigest(Digest.SHA256, sequenceOf(data)) } }
            hsm.ops() shouldBe listOf("digest", "digest")
        }
    }

    "the remote providers translate their own timeout into ProviderOperationFailed at their boundary" {
        RemoteHsm(providerTimeout = 50.milliseconds).use { hsm ->
            hsm.inject("digest", RemoteHsm.Fault.Delay(5.seconds))
            shouldThrow<ProviderOperationFailed> {
                hsm.armed { RemoteDigestProvider.doDigest(Digest.SHA256, sequenceOf(byteArrayOf(1))) }
            }
        }
    }

    "a mismatching digest answer is detected by the provider" {
        RemoteHsm().use { hsm ->
            hsm.inject("digest", RemoteHsm.Fault.Mismatch)
            shouldThrow<IllegalStateException> {
                hsm.armed { RemoteDigestProvider.doDigest(Digest.SHA256, sequenceOf(byteArrayOf(1))) }
            }
        }
    }
}
