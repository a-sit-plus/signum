@file:OptIn(SignumInternals::class, SecretExposure::class)

package at.asitplus.signum.spi.layer2

import at.asitplus.awesn1.Asn1Null
import at.asitplus.awesn1.Asn1OctetString
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.Pkcs8PrivateKeyInfo
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.Asn1PrivateKeyFormatProvider
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.installIndispensable
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.RsaPrivateKey
import at.asitplus.signum.indispensable.sign.asn1
import at.asitplus.signum.indispensable.toJcaPrivateKey
import at.asitplus.signum.indispensable.toPrivateKey
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import java.security.KeyPairGenerator

private val foreignOid = ObjectIdentifier("1.3.6.1.4.1.55555.99")
private val leakingDeclineOid = ObjectIdentifier("1.3.6.1.4.1.55555.98")
private val failingOid = ObjectIdentifier("1.3.6.1.4.1.55555.97")
private val backendFailure = java.io.IOException("private key backend unavailable")

val CodecContractTest by matrixSuite {
    Signum.installIndispensable()
    ServiceLoader.register<Asn1PrivateKeyFormatProvider>(object : Asn1PrivateKeyFormatProvider {
        override fun decodeFromAsn1(privateKeyInfo: Pkcs8PrivateKeyInfo): PrivateKey? {
            if (privateKeyInfo.algorithmOid == failingOid) throw backendFailure
            if (privateKeyInfo.algorithmOid != leakingDeclineOid) return null
            val secret = Canary.token
            throw UnsupportedCryptoException(secret, IllegalArgumentException(secret)).apply {
                addSuppressed(IllegalStateException(secret))
            }
        }
    })

    "unsupported and malformed PKCS#8 keys round-trip without exposing private data" {
        val key = EcdsaPrivateKey.WithPublicKey(Canary.scalar, ECCurve.SECP_256_R_1).asn1.toRepresentation()
        val secret = Canary.token.encodeToByteArray()
        val garbage = Asn1OctetString(secret)
        val variants = listOf(
            key.copy(privateKeyAlgorithm = X509AlgorithmIdentifier(key.algorithmOid, foreignOid.encodeToTlv())),
            key.copy(privateKeyAlgorithm = X509AlgorithmIdentifier(key.algorithmOid, Asn1Sequence(emptyList()))),
            key.copy(privateKeyAlgorithm = X509AlgorithmIdentifier(foreignOid, null)),
            key.copy(privateKey = garbage),
            key.copy(privateKeyAlgorithm = X509AlgorithmIdentifier(RsaPrivateKey.oid, Asn1Null), privateKey = garbage),
        )
        for (variant in variants) {
            val encoded = Signum.Der.encodeToByteArray(Pkcs8PrivateKeyInfo.serializer(), variant)
            val decoded = PrivateKey.fromAsn1(encoded).shouldBeInstanceOf<PrivateKey.Unknown>()
            decoded.asn1.toDer() shouldBe encoded
            val needles = Canary.needles("scalar", Canary.scalar) + Canary.needles("encoded", encoded) +
                Canary.needles("secret bytes", secret) + ("plaintext" to Canary.token)
            Canary.scan(decoded.lookupResult, needles) shouldBe emptySet()
            Canary.scanText(decoded.toString(), needles) shouldBe emptySet()
        }
    }

    "malformed private key containers report safe parser diagnostics" {
        val input = Canary.token.encodeToByteArray()
        val pem = "-----BEGIN ${Canary.token}-----\nAQID\n-----END PRIVATE KEY-----"
        val needles = Canary.needles("input", input) + ("plaintext" to Canary.token)
        Canary.scan(shouldThrow<Throwable> { PrivateKey.fromAsn1(input) }, needles) shouldBe emptySet()
        Canary.scan(shouldThrow<IllegalArgumentException> { PrivateKey.fromAsn1(pem) }, needles) shouldBe emptySet()
    }

    "an ordinary private-key provider failure is retained on the unknown value" {
        val source = Pkcs8PrivateKeyInfo(X509AlgorithmIdentifier(failingOid, null), Asn1OctetString(byteArrayOf(1)))
        val opaque = PrivateKey.fromAsn1(source).shouldBeInstanceOf<PrivateKey.Unknown>()
        opaque.lookupResult.suppressedExceptions.single() shouldBeSameInstanceAs backendFailure
    }

    "a third-party failure is retained but its diagnostic is absent from the unknown key's rendering" {
        val source = Pkcs8PrivateKeyInfo(X509AlgorithmIdentifier(leakingDeclineOid, null), Asn1OctetString(byteArrayOf(1)))
        val opaque = PrivateKey.fromAsn1(source).shouldBeInstanceOf<PrivateKey.Unknown>()
        val needles = mapOf("third-party diagnostic" to Canary.token)
        Canary.scan(opaque.lookupResult, needles) shouldBe needles.keys
        Canary.scanText(opaque.toString(), needles) shouldBe emptySet()
    }

    "unrecognised or unreadable JCA private keys decline without exposing their encoding or toString" {
        val unsupportedKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair().private
        val malformedKey = object : java.security.PrivateKey {
            override fun getAlgorithm() = "unsupported"
            override fun getFormat() = "PKCS#8"
            override fun getEncoded() = Canary.token.encodeToByteArray()
            override fun toString() = Canary.token
        }
        for (key in listOf(unsupportedKey, malformedKey)) {
            val failure = shouldThrow<UnsupportedCryptoException> { key.toPrivateKey() }
            Canary.scan(failure, Canary.needles("private", key.encoded) + ("plaintext" to Canary.token)) shouldBe emptySet()
            failure.suppressedExceptions.isNotEmpty() shouldBe (key === malformedKey)
        }
    }
}
