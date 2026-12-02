@file:OptIn(SecretExposure::class)

package at.asitplus.signum.spi.layer2

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.signum.ServiceLoader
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
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCode
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCodeOperationProvider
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
import at.asitplus.signum.supreme.mac.SupremeHMACOperationsProvider
import at.asitplus.signum.supreme.sign.SupremeKotlinVerifierProvider
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

private val data = ByteArray(300) { (it * 5).toByte() }
private val unknownHmacOid = ObjectIdentifier("1.3.6.1.4.1.55555.98")
private val recoverableHmac = HMAC(UnknownTestDigest, ObjectIdentifier("1.3.6.1.4.1.55555.99"))
private object UnknownContractKdf : KDF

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
    ServiceLoader.register<MessageAuthenticationCodeOperationProvider>(object : MessageAuthenticationCodeOperationProvider {
        override suspend fun doMAC(mac: MessageAuthenticationCode, key: ByteArray, message: Sequence<ByteArray>): ByteArray? {
            if (mac !== recoverableHmac) return null
            return Mac.getInstance("HmacSHA256").run {
                init(SecretKeySpec(key, "HmacSHA256"))
                message.forEach { update(it) }
                doFinal()
            }
        }
    })
    ServiceLoader.register<MessageAuthenticationCodeOperationProvider>(object : MessageAuthenticationCodeOperationProvider {
        override suspend fun doMAC(mac: MessageAuthenticationCode, key: ByteArray, message: Sequence<ByteArray>): ByteArray? =
            if (mac === recoverableHmac) SupremeHMACOperationsProvider.doMAC(mac, key, message) else null
    })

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

    "verifierFor rejects a key that does not fit the algorithm" {
        val rsaKey = Signer.Ephemeral { rsa { bits = 2048 } }.publicKey
        val failure = shouldThrow<UnsupportedCryptoException> { EcdsaAlgorithm.withSHA256.verifierFor(rsaKey) }
        failure.suppressedExceptions.any { it is IllegalArgumentException } shouldBe true
    }

    // ------------------------------------------------------------------------------------------ S1
    "S1 signerFor with an RSA key for ECDSA collects a key mismatch without exposing key material" {
        val rsa = Signer.Ephemeral { rsa { bits = 2048 } }.exportPrivateKey() as RsaPrivateKey
        val needles = Canary.needles("pkcs1", rsa.asn1.pkcs1.toDer()) +
            Canary.needles("d", rsa.toJcaPrivateKey().privateExponent.toByteArray())
        val ex = shouldThrow<UnsupportedCryptoException> { EcdsaAlgorithm.withSHA256.signerFor(rsa) }
        ex.suppressedExceptions.single().shouldBeInstanceOf<IllegalArgumentException>()
        Canary.scan(ex, needles) shouldBe emptySet()
    }

    "S1 signerFor with an EC key for RSA collects a key mismatch without exposing key material" {
        val key = EcdsaPrivateKey.WithPublicKey(Canary.scalar, ECCurve.SECP_256_R_1)
        val ex = shouldThrow<UnsupportedCryptoException> { RsaAlgorithm.withSHA256andPKCS1Padding.signerFor(key) }
        ex.suppressedExceptions.single().shouldBeInstanceOf<IllegalArgumentException>()
        Canary.scan(ex, Canary.needles("scalar", Canary.scalar)) shouldBe emptySet()
    }

    "S1 signerFor with a key no provider accepts fails with UnsupportedCryptoException that does not render the key" {
        val pub = EcdsaPrivateKey.WithPublicKey(Canary.scalar, ECCurve.SECP_256_R_1).publicKey
        val naive = NaivePrivateKey(Canary.scalar, pub)
        val ex = shouldThrow<UnsupportedCryptoException> { EcdsaAlgorithm.withSHA256.signerFor(naive) }
        Canary.scan(ex, Canary.needles("scalar", Canary.scalar)) shouldBe emptySet()
    }

    // ------------------------------------------------------------------------------------------ N2: nested lookups
    "N2 digest exhaustion leaves the message intact for the next HMAC provider" {
        val key = ByteArray(16) { 1 }
        val expected = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            doFinal(data)
        }
        val message = StreamSequence(data, chunk = 64)
        recoverableHmac.mac(key, message) shouldBe expected
        message.iterations.get() shouldBe 1
    }

    "N2 digest exhaustion after HMAC has read the message prevents MAC fallback" {
        var digests = 0
        val scenario = Scenario().apply {
            digestResult = { chunks ->
                if (++digests == 1) {
                    val digest = java.security.MessageDigest.getInstance("SHA-256")
                    chunks.forEach { digest.update(it) }
                    digest.digest()
                } else null
            }
        }
        val message = StreamSequence(data, chunk = 64)
        shouldThrow<IllegalStateException> {
            scenario.armed { recoverableHmac.mac(ByteArray(16) { 1 }, message) }
        }
        digests shouldBe 2
        message.iterations.get() shouldBe 1
    }

    "N2 exhaustion reaches the caller when no HMAC or KDF provider can complete the operation" {
        val hmac = HMAC(UnknownTestDigest, unknownHmacOid)
        shouldThrow<UnsupportedCryptoException> { hmac.mac(ByteArray(16) { 1 }, data) }
        shouldThrow<UnsupportedCryptoException> {
            PBKDF2(hmac)(1).deriveKey(byteArrayOf(1), byteArrayOf(2), 32.bytes)
        }
    }

    "N2 a nested digest failure is collected when the MAC lookup is exhausted" {
        val failure = java.io.IOException("digest unavailable")
        val scenario = Scenario().apply { digestResult = { throw failure } }
        val message = CountingSequence(listOf(data))
        val exhausted = scenario.armed {
            shouldThrow<UnsupportedCryptoException> { HMAC(UnknownTestDigest, unknownHmacOid).mac(ByteArray(16) { 1 }, message) }
        }
        exhausted.suppressedExceptions.single().suppressedExceptions.single() shouldBeSameInstanceAs failure
        message.iterations.get() shouldBe 0
    }

    "N2 direct exhaustion stays UnsupportedCryptoException: unknown digest, MAC and KDF" {
        shouldThrow<UnsupportedCryptoException> { UnknownTestDigest.digest(data) }
        shouldThrow<UnsupportedCryptoException> { UnknownTestMac.mac(ByteArray(16), data) }
        shouldThrow<UnsupportedCryptoException> { UnknownContractKdf.deriveKey(byteArrayOf(1), byteArrayOf(2), 32.bytes) }
    }
}
