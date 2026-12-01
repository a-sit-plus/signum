@file:OptIn(SecretExposure::class)

package at.asitplus.signum.spi.layer2

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.catching
import at.asitplus.signum.ProviderOperationFailed
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.JCAProviderRef
import at.asitplus.signum.dsl.VerifierConfiguration
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.jvm
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.kdf.KDF
import at.asitplus.signum.indispensable.kdf.PBKDF2
import at.asitplus.signum.indispensable.kdf.deriveKey
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.mac.mac
import at.asitplus.signum.indispensable.misc.bytes
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaPrivateKey
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.asn1
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.signerFor
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.indispensable.toJcaPrivateKey
import at.asitplus.signum.supreme.sign.SupremeKotlinVerifierProvider
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf

private val data = ByteArray(300) { (it * 5).toByte() }
private val unknownHmacOid = ObjectIdentifier("1.3.6.1.4.1.55555.98")
private object UnknownContractKdf : KDF

private suspend fun thrown(block: suspend () -> Any): Throwable? = catching { block() }.exceptionOrNull()

private fun Throwable?.shouldBeProviderFailure(): ProviderOperationFailed {
    val failure = shouldBeInstanceOf<ProviderOperationFailed>()
    failure.cause.shouldBeNull()
    failure.suppressed.toList().shouldBeEmpty()
    return failure
}

/** Captures the resolved verifier configuration of a lookup (its constructor is internal). */
private suspend fun capturedConfig(key: EcdsaPublicKey, provider: JCAProviderRef?): VerifierConfiguration {
    lateinit var config: VerifierConfiguration
    val _ = EcdsaAlgorithm.withSHA256.verifierFor(key) {
        if (provider != null) jvm { this.provider = provider }
        config = this
    }
    return config
}

/**
 * Contract tests for the operation providers (digest, MAC, KDF, verifier, in-memory keys) against Supreme's built-ins
 * and the gated providers of this package.
 */
val OperationContractTest by matrixSuite {
    Layer2Providers.install()

    // ------------------------------------------------------------------------------------------ E3
    "E3 the Kotlin verifier declines (null) when a specific JCA provider is requested" {
        val key = Signer.Ephemeral { ec { } }.publicKey as EcdsaPublicKey
        val config = capturedConfig(key, JCAProviderRef.ByName("SunEC"))
        SupremeKotlinVerifierProvider.verifierFor(EcdsaAlgorithm.withSHA256, key, config).shouldBeNull()
    }

    "E3 with a JCA provider requested, verifierFor serves a verifier that accepts valid and rejects invalid signatures" {
        val signer = Signer.Ephemeral { ec { } }
        val verifier = signer.signatureAlgorithm.verifierFor(signer.publicKey) { jvm { provider = JCAProviderRef.ByName("SunEC") } }
        val sig = signer.sign(data).signature
        verifier.verify(data, sig) shouldBe SignatureVerifier.Success
        shouldThrow<InvalidSignature> { verifier.verify(data + 1.toByte(), sig) }
    }

    "E3 without a JCA provider the Kotlin verifier serves and verifies" {
        val signer = Signer.Ephemeral { ec { } }
        val key = signer.publicKey as EcdsaPublicKey
        val verifier = SupremeKotlinVerifierProvider.verifierFor(EcdsaAlgorithm.withSHA256, key, capturedConfig(key, null))
            .shouldNotBeNull()
        val sig = signer.sign(data).signature
        verifier.verify(data, sig) shouldBe SignatureVerifier.Success
        shouldThrow<InvalidSignature> { verifier.verify(data + 1.toByte(), sig) }
    }

    "V3 standard RSA and ECDSA verification keeps working through verifierFor" {
        for (signer in listOf(Signer.Ephemeral { ec { } }, Signer.Ephemeral { rsa { bits = 2048 } })) {
            val sig = signer.sign(data).signature
            signer.signatureAlgorithm.verifierFor(signer.publicKey).verify(data, sig) shouldBe SignatureVerifier.Success
        }
    }

    // ------------------------------------------------------------------------------------------ V1, V2
    "V1 verifierFor with a key that does not fit the algorithm fails with IllegalArgumentException before any provider is asked" {
        val rsaKey = Signer.Ephemeral { rsa { bits = 2048 } }.publicKey
        val scenario = Scenario("V1")
        scenario.armed { shouldThrow<IllegalArgumentException> { EcdsaAlgorithm.withSHA256.verifierFor(rsaKey) } }
        scenario.calls.get() shouldBe 0
    }

    "V2 verifierFor with a key on another curve than the algorithm requires fails with IllegalArgumentException before any provider is asked" {
        val p256 = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }.publicKey
        val scenario = Scenario("V2")
        scenario.armed {
            shouldThrow<IllegalArgumentException> { EcdsaAlgorithm(Digest.SHA256, ECCurve.SECP_384_R_1).verifierFor(p256) }
        }
        scenario.calls.get() shouldBe 0
    }

    // ------------------------------------------------------------------------------------------ S1
    "S1 signerFor with an RSA key for ECDSA fails with IllegalArgumentException that carries no key material" {
        val rsa = Signer.Ephemeral { rsa { bits = 2048 } }.exportPrivateKey() as RsaPrivateKey
        val needles = Canary.needles("pkcs1", rsa.asn1.pkcs1.toDer()) +
            Canary.needles("d", rsa.toJcaPrivateKey().privateExponent.toByteArray())
        val ex = shouldThrow<IllegalArgumentException> { EcdsaAlgorithm.withSHA256.signerFor(rsa) }
        Canary.scan(ex, needles) shouldBe emptySet()
    }

    "S1 signerFor with an EC key for RSA fails with IllegalArgumentException that carries no key material" {
        val key = EcdsaPrivateKey.WithPublicKey(Canary.scalar, ECCurve.SECP_256_R_1)
        val ex = shouldThrow<IllegalArgumentException> { RsaAlgorithm.withSHA256andPKCS1Padding.signerFor(key) }
        Canary.scan(ex, Canary.needles("scalar", Canary.scalar)) shouldBe emptySet()
    }

    "S1 signerFor with a key no provider accepts fails with UnsupportedCryptoException that does not render the key" {
        val pub = EcdsaPrivateKey.WithPublicKey(Canary.scalar, ECCurve.SECP_256_R_1).publicKey
        val naive = NaivePrivateKey(Canary.scalar, pub)
        val ex = shouldThrow<UnsupportedCryptoException> { EcdsaAlgorithm.withSHA256.signerFor(naive) }
        Canary.scan(ex, Canary.needles("scalar", Canary.scalar)) shouldBe emptySet()
    }

    // ------------------------------------------------------------------------------------------ N2: nested lookups
    "N2 the built-in HMAC over a digest no provider supports fails with ProviderOperationFailed (mandatory dependency)" {
        thrown { HMAC(UnknownTestDigest, unknownHmacOid).mac(ByteArray(16) { 1 }, data) }.shouldBeProviderFailure()
    }

    "N2 the built-in PBKDF2 over an HMAC no provider can compute fails with ProviderOperationFailed (mandatory dependency)" {
        thrown { PBKDF2(HMAC(UnknownTestDigest, unknownHmacOid))(1).deriveKey(byteArrayOf(1), byteArrayOf(2), 32.bytes) }
            .shouldBeProviderFailure()
    }

    "N2 direct exhaustion stays UnsupportedCryptoException: unknown digest, MAC and KDF" {
        shouldThrow<UnsupportedCryptoException> { UnknownTestDigest.digest(data) }
        shouldThrow<UnsupportedCryptoException> { UnknownTestMac.mac(ByteArray(16), data) }
        shouldThrow<UnsupportedCryptoException> { UnknownContractKdf.deriveKey(byteArrayOf(1), byteArrayOf(2), 32.bytes) }
    }
}
