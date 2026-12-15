@file:OptIn(at.asitplus.signum.indispensable.SecretExposure::class)

package at.asitplus.signum.supreme.sign.mldsa

import at.asitplus.signum.indispensable.pki.CertificateChain
import android.content.pm.PackageManager
import android.os.Build
import androidx.test.platform.app.InstrumentationRegistry
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.attestation
import at.asitplus.signum.dsl.hardware
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPrivateKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.signerFor
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupremeMlDsa
import at.asitplus.signum.supreme.os.AndroidKeyStoreProvider
import at.asitplus.signum.supreme.os.AndroidKeystoreSigner
import at.asitplus.testballoon.matrix.MatrixSuiteScope
import at.asitplus.testballoon.matrix.matrixSuite
import de.infix.testBalloon.framework.core.TestConfig
import de.infix.testBalloon.framework.core.disable
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.spec.X509EncodedKeySpec
import kotlin.random.Random
import java.security.Signature as JcaSignature

/** Registers [name] as a disabled test whose name gives the [reason], so that reports list it as skipped. */
private fun MatrixSuiteScope.skipped(name: String, reason: String) =
    test("$name (skipped: $reason)", testConfig = TestConfig.disable()) {}

/** Why this device cannot hold attested Android Keystore keys of [set], or `null` if it can. */
private fun keystoreUnsupportedReason(set: MlDsaParameterSet): String? {
    val packageManager = InstrumentationRegistry.getInstrumentation().targetContext.packageManager
    return when {
        !set.isSupportedByAndroidKeystore() -> "Android Keystore ML-DSA needs API $ANDROID_MLDSA_MIN_SDK"
        !packageManager.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE, 500) -> "needs KeyMint 5"
        else -> null
    }
}

/** Creates an attested Android Keystore key of [set], runs [block] with its signer, and deletes it. */
private suspend fun withAttestedKey(set: MlDsaParameterSet, block: suspend (AndroidKeystoreSigner) -> Unit) {
    val alias = "signum-mldsa-" + Random.nextLong().toULong().toString(16)
    try {
        block(AndroidKeyStoreProvider.createSigningKey(alias) {
            mlDsa { parameterSet = set }
            hardware { attestation { challenge = Random.nextBytes(16) } }
        })
    } finally {
        catchingUnwrapped { AndroidKeyStoreProvider.deleteSigningKey(alias) }.getOrDefault(Unit)
    }
}

/**
 * Android Keystore signing, in-memory signing and Signum verification, cross-checked against the platform JCA.
 */
@OptIn(SecretExposure::class)
val MlDsaAndroidDeviceTest by matrixSuite {
    Signum.installSupremeMlDsa()
    val message = "signum ml-dsa on android".encodeToByteArray()

    if (Build.VERSION.SDK_INT >= ANDROID_MLDSA_MIN_SDK)
        skipped("below API 37, ML-DSA is rejected before touching the Keystore", "the device runs API ${Build.VERSION.SDK_INT}")
    else "below API 37, ML-DSA is rejected before touching the Keystore" - {
        "the Keystore reports no support" { MlDsaParameterSet.ML_DSA_65.isSupportedByAndroidKeystore() shouldBe false }
        "key creation fails with UnsupportedCryptoException" {
            shouldThrow<UnsupportedCryptoException> {
                AndroidKeyStoreProvider.createSigningKey("signum-mldsa-old") { mlDsa { } }
            }
        }
    }

    data("ephemeral signers", MlDsaParameterSet.entries, nameFn = { it.jcaName }) - { set ->
        val algorithm = MlDsaSignatureAlgorithm[set]
        suspend fun signer() = Signer.Ephemeral { mlDsa { parameterSet = set } }

        "use the parameter set's algorithm" { signer().signatureAlgorithm shouldBe algorithm }
        "sign verifiably" {
            val signer = signer()
            signer.makeVerifier().verify(message, signer.sign(message).signature.shouldBeInstanceOf<MlDsaSignature>()) shouldBe
                    SignatureVerifier.Success
        }
        "export a key that re-imports through PKCS#8 with the same public key" {
            val signer = signer()
            val exported = signer.shouldBeInstanceOf<Signer.WithExportableKey>().exportPrivateKey()
                .shouldBeInstanceOf<MlDsaPrivateKey.WithPublicKey>()
            val reimported = PrivateKey.fromAsn1(exported.asn1.toDer()).shouldBeInstanceOf<MlDsaPrivateKey.WithoutPublicKey>()
            algorithm.signerFor(reimported.withPublicKey()).publicKey shouldBe signer.publicKey
        }
        "export a key whose re-import signs verifiably" {
            val signer = signer()
            val exported = signer.shouldBeInstanceOf<Signer.WithExportableKey>().exportPrivateKey()
            val reimported = PrivateKey.fromAsn1(exported.asn1.toDer()).shouldBeInstanceOf<MlDsaPrivateKey.WithoutPublicKey>()
            val restored = algorithm.signerFor(reimported.withPublicKey())
            signer.makeVerifier().verify(message, restored.sign(message).signature) shouldBe SignatureVerifier.Success
        }
    }

    data("signatures from outside the Keystore", MlDsaParameterSet.entries, nameFn = { it.jcaName }) - { set ->
        val algorithm = MlDsaSignatureAlgorithm[set]
        // Generated independently with Bouncy Castle, so this checks verification without KeyMint.
        val bc = BouncyCastleProvider()
        val pair = KeyPairGenerator.getInstance(set.jcaName, bc).generateKeyPair()
        val signature = JcaSignature.getInstance(set.jcaName, bc).run {
            initSign(pair.private)
            update(message)
            MlDsaSignature(sign())
        }
        val publicKey by lazy { PublicKey.fromAsn1(pair.public.encoded).shouldBeInstanceOf<MlDsaPublicKey>() }

        "verify" { algorithm.verifierFor(publicKey).verify(message, signature) shouldBe SignatureVerifier.Success }
        "fail verification for another message" {
            shouldThrow<InvalidSignature> { algorithm.verifierFor(publicKey).verify(byteArrayOf(), signature) }
        }
    }

    data("verification", MlDsaParameterSet.entries, nameFn = { it.jcaName }) - { set ->
        "uses the platform's ML-DSA from API 37, Bouncy Castle below" {
            val signer = Signer.Ephemeral { mlDsa { parameterSet = set } }
            val verifier = signer.makeVerifier().shouldBeInstanceOf<MlDsaJcaVerifier>()
            verifier.jcaProvider.isBouncyCastle() shouldBe (Build.VERSION.SDK_INT < ANDROID_MLDSA_MIN_SDK)
        }
        "succeeds with the selected provider" {
            val signer = Signer.Ephemeral { mlDsa { parameterSet = set } }
            signer.makeVerifier().verify(message, signer.sign(message).signature) shouldBe SignatureVerifier.Success
        }
    }

    data("attested Keystore keys", MlDsaParameterSet.entries, nameFn = { it.jcaName }) - { set ->
        val reason = keystoreUnsupportedReason(set)
        if (reason != null) skipped("create, sign, verify", reason)
        else {
            "carry the parameter set and algorithm" {
                withAttestedKey(set) { signer ->
                    signer.publicKey.shouldBeInstanceOf<MlDsaPublicKey>().parameterSet shouldBe set
                    signer.signatureAlgorithm shouldBe MlDsaSignatureAlgorithm[set]
                }
            }
            "attest the ML-DSA key in the leaf certificate (the chain above it is EC)" {
                withAttestedKey(set) { signer ->
                    signer.attestation.shouldBeInstanceOf<AndroidKeystoreAttestation>()
                        .certificateChain.let(::CertificateChain).first().publicKey shouldBe signer.publicKey
                }
            }
            "sign verifiably with Signum" {
                withAttestedKey(set) { signer ->
                    val signature = signer.sign(message).signature.shouldBeInstanceOf<MlDsaSignature>()
                    signature.rawBytes.size shouldBe set.signatureLength.bytes.toInt()
                    signer.makeVerifier().verify(message, signature) shouldBe SignatureVerifier.Success
                }
            }
            "sign verifiably with the platform's own ML-DSA" {
                withAttestedKey(set) { signer ->
                    val signature = signer.sign(message).signature as MlDsaSignature
                    val platformKey = KeyFactory.getInstance("ML-DSA")
                        .generatePublic(X509EncodedKeySpec(signer.publicKey.asn1.toDer()))
                    JcaSignature.getInstance("ML-DSA").run {
                        initVerify(platformKey); update(message); verify(signature.rawBytes)
                    } shouldBe true
                }
            }
        }
    }
}
