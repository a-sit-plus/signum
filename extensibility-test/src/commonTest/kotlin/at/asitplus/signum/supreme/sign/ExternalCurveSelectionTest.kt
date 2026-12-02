package at.asitplus.signum.supreme.sign

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.VerifierConfiguration
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.ecmath.double
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.ECPoint
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.ShortWeierstrassCurve
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.iosEncodedPublicKeyLength
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.toBigInteger
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

private val builtInCurve = ECCurve.SECP_256_R_1
private val externalCurve = object : ShortWeierstrassCurve by builtInCurve {
    override val oid = ObjectIdentifier("1.3.6.1.4.1.55555.3")
}

private object ExternalCurveVerifierProvider : SignatureVerifierProvider {
    override suspend fun verifierFor(
        algorithm: SignatureAlgorithm,
        key: PublicKey,
        config: VerifierConfiguration,
    ): SignatureVerifier? {
        if (algorithm !is EcdsaAlgorithm || algorithm.requiredCurve !== externalCurve ||
            key !is EcdsaPublicKey || key.curve !== externalCurve) return null
        val delegateKey = EcdsaPublicKey.fromUncompressed(builtInCurve, key.xBytes, key.yBytes)
        val delegate = EcdsaAlgorithm(algorithm.digest, builtInCurve).verifierFor(delegateKey)
        return object : SignatureVerifier by delegate {
            override val signatureAlgorithm = algorithm
            override val publicKey = key
        }
    }
}

val ExternalCurveSelectionTest by matrixSuite {
    Signum.installSupreme()
    ServiceLoader.register<SignatureVerifierProvider>(ExternalCurveVerifierProvider)
    val builtInPrivateKey = EcdsaPrivateKey.WithPublicKey(1.toBigInteger(), builtInCurve)

    "a curve provider can define its own point representation" {
        val model = object : ECCurve {
            override val name = "Custom model"
            override val oid = ObjectIdentifier("1.3.6.1.4.1.55555.4")
            override val order = builtInCurve.order
            override val cofactor = 1
        }
        val point: ECPoint = object : ECPoint {
            override val curve = model
        }
        point.curve shouldBe model
        shouldThrow<UnsupportedCryptoException> { Signer.Ephemeral { ec { curve = model } } }
    }

    "same-size custom EC keys can select an external verifier" {
        val publicKey = EcdsaPublicKey.fromUncompressed(
            externalCurve, builtInPrivateKey.publicKey.xBytes, builtInPrivateKey.publicKey.yBytes,
        )
        externalCurve.coordinateLength shouldBe builtInCurve.coordinateLength
        val algorithm = EcdsaAlgorithm(Digest.SHA256, externalCurve)
        lateinit var config: VerifierConfiguration
        val verifier = algorithm.verifierFor(publicKey) { config = this }
        SupremeKotlinVerifierProvider.verifierFor(algorithm, publicKey, config) shouldBe null
        val message = byteArrayOf(1, 2, 3)
        val signature = EcdsaAlgorithm.withSHA256.signerFor(builtInPrivateKey).sign(message).signature
        verifier.publicKey shouldBe publicKey
        verifier.verify(message, signature) shouldBe SignatureVerifier.Success

        shouldThrow<UnsupportedCryptoException> { publicKey.publicPoint.double() }
        shouldThrow<UnsupportedCryptoException> { externalCurve.iosEncodedPublicKeyLength }
        shouldThrow<UnsupportedCryptoException> { Signer.Ephemeral { ec { curve = externalCurve } } }
    }

    "built-in ECDSA operations reject a key on another curve than the algorithm requires" {
        for (wrongCurve in listOf(externalCurve, ECCurve.SECP_384_R_1)) {
            val mismatched = EcdsaAlgorithm(Digest.SHA256, wrongCurve)
            val verifierFailure = shouldThrow<UnsupportedCryptoException> { mismatched.verifierFor(builtInPrivateKey.publicKey) }
            val signerFailure = shouldThrow<UnsupportedCryptoException> { mismatched.signerFor(builtInPrivateKey) }
            verifierFailure.suppressedExceptions.any { it is IllegalArgumentException } shouldBe true
            signerFailure.suppressedExceptions.any { it is IllegalArgumentException } shouldBe true
        }
    }
}
