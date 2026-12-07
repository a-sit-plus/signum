package at.asitplus.signum.examples.ext

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.Asn1DigestAlgorithmProvider
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.DigestOperationProvider
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.installIndispensable
import at.asitplus.signum.indispensable.kdf.KDF
import at.asitplus.signum.indispensable.kdf.KDFOperationProvider
import at.asitplus.signum.indispensable.kdf.deriveKey
import at.asitplus.signum.indispensable.mac.Asn1MACAlgorithmProvider
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCode
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCodeOperationProvider
import at.asitplus.signum.indispensable.mac.mac
import at.asitplus.signum.indispensable.misc.BitLength
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.indispensable.misc.bytes
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

// --8<-- [start:ext-digest-provider]
    object XorDigest : Digest {
    /* (1)! */ override val sourceRepresentation get() = SourceRepresentationStorage()
        override val name = "XOR-8"
        override val inputBlockSize = 8.bit
        override val outputLength = 8.bit
        val ALG = X509AlgorithmIdentifier(ObjectIdentifier("1.3.6.1.4.1.55555.10.1"), null)
    }

/* (2)! */ object XorDigestProvider : Asn1DigestAlgorithmProvider, DigestOperationProvider {
        override fun encodeToAsn1(value: Digest) = XorDigest.ALG.takeIf { value == XorDigest }
        override fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier) =
            XorDigest.takeIf { algorithmIdentifier == XorDigest.ALG }
    /* (3)! */ override val knownAlgorithms = listOf(XorDigest)

        override suspend fun doDigest(digest: Digest, data: Sequence<ByteArray>): ByteArray? {
        /* (4)! */ if (digest != XorDigest) return null
            return byteArrayOf(data.flatMap { it.asSequence() }.fold(0) { acc, b -> acc xor b.toInt() }.toByte())
        }
    }
// --8<-- [end:ext-digest-provider]

// --8<-- [start:ext-mac-provider]
object XorMac : MessageAuthenticationCode {
    override val sourceRepresentation get() = SourceRepresentationStorage()
    override val outputLength = 8.bit
    val ALG = X509AlgorithmIdentifier(ObjectIdentifier("1.3.6.1.4.1.55555.10.2"), null)
}

object XorMacProvider : Asn1MACAlgorithmProvider, MessageAuthenticationCodeOperationProvider {
    override fun encodeToAsn1(value: MessageAuthenticationCode) = XorMac.ALG.takeIf { value == XorMac }
    override fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier) =
        XorMac.takeIf { algorithmIdentifier == XorMac.ALG }

    override suspend fun doMAC(mac: MessageAuthenticationCode, key: ByteArray, message: Sequence<ByteArray>): ByteArray? {
        if (mac != XorMac) return null
    /* (1)! */ return XorDigest.digest(sequenceOf(key) + message)
    }
}
// --8<-- [end:ext-mac-provider]

// --8<-- [start:ext-kdf-provider]
/* (1)! */ object RepeatingKdf : KDF

    object RepeatingKdfProvider : KDFOperationProvider {
        override suspend fun deriveKey(kdf: KDF, salt: ByteArray, ikm: ByteArray, derivedKeyLength: BitLength): ByteArray? {
            if (kdf != RepeatingKdf) return null
            val material = salt + ikm
            require(material.isNotEmpty()) { "Nothing to repeat" }
            return ByteArray(derivedKeyLength.bytes.toInt()) { material[it % material.size] }
        }
    }
// --8<-- [end:ext-kdf-provider]

private object PreferredKdf : KDF
private object FallbackOnlyKdf : KDF

private object FirstProvider : KDFOperationProvider {
    override suspend fun deriveKey(kdf: KDF, salt: ByteArray, ikm: ByteArray, derivedKeyLength: BitLength) =
        if (kdf == PreferredKdf || kdf == FallbackOnlyKdf) ByteArray(derivedKeyLength.bytes.toInt()) { 1 } else null
}

// --8<-- [start:ext-register-order]
private object LatestProvider : KDFOperationProvider {
    override suspend fun deriveKey(kdf: KDF, salt: ByteArray, ikm: ByteArray, derivedKeyLength: BitLength): ByteArray? =
        when (kdf) {
            PreferredKdf -> ByteArray(derivedKeyLength.bytes.toInt()) { 2 }
        /* (3)! */ FallbackOnlyKdf -> throw UnsupportedCryptoException("Only the preferred KDF is supported")
            else -> null
        }
}

fun registerProviders() {
/* (1)! */ Signum.installIndispensable()
    ServiceLoader.register<KDFOperationProvider>(FirstProvider)
/* (2)! */ ServiceLoader.register<KDFOperationProvider>(LatestProvider)
}
// --8<-- [end:ext-register-order]

val OperationProviderExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installSupreme()
    registerProviders()
    ServiceLoader.register<Asn1DigestAlgorithmProvider>(XorDigestProvider)
    ServiceLoader.register<DigestOperationProvider>(XorDigestProvider)
    ServiceLoader.register<Asn1MACAlgorithmProvider>(XorMacProvider)
    ServiceLoader.register<MessageAuthenticationCodeOperationProvider>(XorMacProvider)
    ServiceLoader.register<KDFOperationProvider>(RepeatingKdfProvider)

    "A custom digest" - {
        "digests data and round-trips through ASN.1" {
            // --8<-- [start:ext-digest-use]
            val digest = XorDigest.digest(byteArrayOf(0x0f, 0x33, 0x01))
            val roundTrip = Digest.fromAsn1(XorDigest.asn1.toDer())
            // --8<-- [end:ext-digest-use]
            digest.toList() shouldBe listOf(0x3d.toByte())
            roundTrip shouldBe XorDigest
        }
        "is listed in Digest.entries" {
            Digest.entries.contains(XorDigest) shouldBe true
        }
        "leaves the built-in digests working" {
            Digest.SHA256.digest("abc".encodeToByteArray()).size shouldBe 32
        }
    }

    "A custom MAC computes tags and round-trips through ASN.1" {
        // --8<-- [start:ext-mac-use]
        val tag = XorMac.mac(byteArrayOf(0x55), byteArrayOf(0x0f, 0x33))
        val roundTrip = MessageAuthenticationCode.fromAsn1(XorMac.asn1.toDer())
        // --8<-- [end:ext-mac-use]
        tag.toList() shouldBe listOf((0x55 xor 0x0f xor 0x33).toByte())
        roundTrip shouldBe XorMac
    }

    "A custom KDF" - {
        "derives keys" {
            // --8<-- [start:ext-kdf-use]
            val key = RepeatingKdf.deriveKey(salt = byteArrayOf(1, 2), ikm = byteArrayOf(3), derivedKeyLength = 5.bytes)
            // --8<-- [end:ext-kdf-use]
            key.toList() shouldBe listOf<Byte>(1, 2, 3, 1, 2)
        }
        "reports a failed derivation with the provider's exception suppressed" {
            val failure = shouldThrow<UnsupportedCryptoException> {
                RepeatingKdf.deriveKey(byteArrayOf(), byteArrayOf(), 1.bytes)
            }
            (failure.suppressedExceptions.single() is IllegalArgumentException) shouldBe true
        }
    }

    "Later registrations win, declining providers fall through" {
        // --8<-- [start:ext-register-order-use]
    /* (1)! */ val preferred = PreferredKdf.deriveKey(byteArrayOf(0), byteArrayOf(0), 2.bytes)
    /* (2)! */ val fallback = FallbackOnlyKdf.deriveKey(byteArrayOf(0), byteArrayOf(0), 2.bytes)
        // --8<-- [end:ext-register-order-use]
        preferred.toList() shouldBe listOf<Byte>(2, 2)
        fallback.toList() shouldBe listOf<Byte>(1, 1)
    }
}
