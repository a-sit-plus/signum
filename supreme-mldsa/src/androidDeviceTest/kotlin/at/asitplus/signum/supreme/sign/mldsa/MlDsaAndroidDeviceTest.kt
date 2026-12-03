package at.asitplus.signum.supreme.sign.mldsa

import android.content.pm.PackageManager
import android.os.Build
import androidx.test.platform.app.InstrumentationRegistry
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.attestation
import at.asitplus.signum.dsl.hardware
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.supreme.installSupremeMlDsa
import at.asitplus.signum.supreme.os.AndroidKeyStoreProvider
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import java.security.KeyPairGenerator
import java.security.Security
import java.security.Signature as JcaSignature
import kotlin.random.Random

/**
 * Android Keystore signing and Signum verification, cross-checked against the platform JCA.
 */
val MlDsaAndroidDeviceTest by matrixSuite {
    Signum.installSupremeMlDsa()
    val message = "signum ml-dsa on android".encodeToByteArray()

    test("below API 37, ML-DSA is rejected before touching the Keystore") {
        if (Build.VERSION.SDK_INT >= 37) return@test
        MlDsaParameterSet.ML_DSA_65.isSupportedByAndroidKeystore() shouldBe false
        shouldThrow<UnsupportedCryptoException> {
            AndroidKeyStoreProvider.createSigningKey("signum-mldsa-old") { mlDsa { } }
        }
    }

    data("ephemeral ML-DSA is unavailable on Android", MlDsaParameterSet.entries, nameFn = { _, it -> it.jcaName }) test { set ->
        shouldThrow<UnsupportedCryptoException> { Signer.Ephemeral { mlDsa { parameterSet = set } } }
    }

    data("verifies signatures from outside the Keystore", MlDsaParameterSet.entries, nameFn = { _, it -> it.jcaName }) test { set ->
        val algorithm = MlDsaSignatureAlgorithm[set]
        if (Security.getProviders("KeyFactory.ML-DSA").isNullOrEmpty()) {
            val publicKey = MlDsaPublicKey(set, ByteArray(set.publicKeySize))
            shouldThrow<UnsupportedCryptoException> { algorithm.verifierFor(publicKey) }
            return@test
        }
        // Generate independently via the platform JCA so this verifies public keys without KeyMint.
        val pair = KeyPairGenerator.getInstance(set.jcaName).generateKeyPair()
        val signature = JcaSignature.getInstance(set.jcaName).run {
            initSign(pair.private)
            update(message)
            MlDsaSignature(sign())
        }
        val publicKey = PublicKey.fromAsn1(pair.public.encoded).shouldBeInstanceOf<MlDsaPublicKey>()
        val verifier = algorithm.verifierFor(publicKey)
        verifier.verify(message, signature) shouldBe SignatureVerifier.Success
        shouldThrow<InvalidSignature> { verifier.verify(byteArrayOf(), signature) }
    }

    data(
        "attested key: create, sign, verify",
        MlDsaParameterSet.entries,
        nameFn = { _, it -> it.jcaName },
    ) test { set ->
        val packageManager = InstrumentationRegistry.getInstrumentation().targetContext.packageManager
        if (!set.isSupportedByAndroidKeystore() ||
            !packageManager.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE, 500)
        ) return@test
        val alias = "signum-mldsa-" + Random.nextLong().toULong().toString(16)
        try {
            val signer = AndroidKeyStoreProvider.createSigningKey(alias) {
                mlDsa { parameterSet = set }
                hardware { attestation { challenge = Random.nextBytes(16) } }
            }
            val publicKey = signer.publicKey.shouldBeInstanceOf<MlDsaPublicKey>()
            publicKey.parameterSet shouldBe set
            signer.signatureAlgorithm shouldBe MlDsaSignatureAlgorithm[set]
            // the attested leaf carries the ML-DSA key; the chain above it is EC
            signer.attestation.shouldBeInstanceOf<at.asitplus.signum.indispensable.AndroidKeystoreAttestation>()
                .certificateChain.first().publicKey shouldBe publicKey

            val signature = signer.sign(message).signature.shouldBeInstanceOf<MlDsaSignature>()
            signature.rawBytes.size shouldBe set.signatureSize
            signer.makeVerifier().verify(message, signature) shouldBe SignatureVerifier.Success
            JcaSignature.getInstance("ML-DSA").run {
                initVerify(publicKey.toJcaPublicKey()); update(message); verify(signature.rawBytes)
            } shouldBe true
        } finally {
            catchingUnwrapped { AndroidKeyStoreProvider.deleteSigningKey(alias) }.getOrDefault(Unit)
        }
    }
}
