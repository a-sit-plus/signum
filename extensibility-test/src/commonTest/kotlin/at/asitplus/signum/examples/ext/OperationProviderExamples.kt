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
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

// --8<-- [start:ext-digest-provider]
object XorDigest : Digest {
    override val sourceRepresentation get() = SourceRepresentationStorage() /* (1)! */
    override val name = "XOR-8"
    override val inputBlockSize = 8.bit
    override val outputLength = 8.bit
    val ALG = X509AlgorithmIdentifier(ObjectIdentifier("1.3.6.1.4.1.55555.10.1"), null)
}

object XorDigestProvider : Asn1DigestAlgorithmProvider, DigestOperationProvider { /* (2)! */
    override fun encodeToAsn1(value: Digest) = XorDigest.ALG.takeIf { value == XorDigest }
    override fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier) =
        XorDigest.takeIf { algorithmIdentifier == XorDigest.ALG }

    override suspend fun doDigest(digest: Digest, data: Sequence<ByteArray>): ByteArray? {
        if (digest != XorDigest) return null /* (3)! */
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
        return XorDigestProvider.doDigest(XorDigest, sequenceOf(key) + message) /* (1)! */
    }
}
// --8<-- [end:ext-mac-provider]

// --8<-- [start:ext-kdf-provider]
object RepeatingKdf : KDF /* (1)! */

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
    override suspend fun deriveKey(kdf: KDF, salt: ByteArray, ikm: ByteArray, derivedKeyLength: BitLength) =
        if (kdf == PreferredKdf) ByteArray(derivedKeyLength.bytes.toInt()) { 2 } else null /* (3)! */
}

fun registerProviders() {
    Signum.installIndispensable() /* (1)! */
    ServiceLoader.register<KDFOperationProvider>(FirstProvider)
    ServiceLoader.register<KDFOperationProvider>(LatestProvider) /* (2)! */
}
// --8<-- [end:ext-register-order]

val OperationProviderExamples by testSuite {

    test("ext-digest-provider: a custom digest with ASN.1 mapping and operation") {
        ServiceLoader.register<Asn1DigestAlgorithmProvider>(XorDigestProvider)
        ServiceLoader.register<DigestOperationProvider>(XorDigestProvider)
        // --8<-- [start:ext-digest-use]
        val digest = XorDigest.digest(byteArrayOf(0x0f, 0x33, 0x01))
        val roundTrip = Digest.fromAsn1(XorDigest.asn1.toDer())
        // --8<-- [end:ext-digest-use]
        digest.toList() shouldBe listOf(0x3d.toByte())
        roundTrip shouldBe XorDigest
        Signum.installSupreme() // built-in digests still resolve: XorDigestProvider declines them
        Digest.SHA256.digest("abc".encodeToByteArray()).size shouldBe 32
    }

    test("ext-mac-provider: a custom MAC with ASN.1 mapping and operation") {
        ServiceLoader.register<Asn1DigestAlgorithmProvider>(XorDigestProvider)
        ServiceLoader.register<DigestOperationProvider>(XorDigestProvider)
        ServiceLoader.register<Asn1MACAlgorithmProvider>(XorMacProvider)
        ServiceLoader.register<MessageAuthenticationCodeOperationProvider>(XorMacProvider)
        // --8<-- [start:ext-mac-use]
        val tag = XorMac.mac(byteArrayOf(0x55), byteArrayOf(0x0f, 0x33))
        val roundTrip = MessageAuthenticationCode.fromAsn1(XorMac.asn1.toDer())
        // --8<-- [end:ext-mac-use]
        tag.toList() shouldBe listOf((0x55 xor 0x0f xor 0x33).toByte())
        roundTrip shouldBe XorMac
    }

    test("ext-kdf-provider: a custom KDF operation") {
        ServiceLoader.register<KDFOperationProvider>(RepeatingKdfProvider)
        // --8<-- [start:ext-kdf-use]
        val key = RepeatingKdf.deriveKey(salt = byteArrayOf(1, 2), ikm = byteArrayOf(3), derivedKeyLength = 5.bytes)
        // --8<-- [end:ext-kdf-use]
        key.toList() shouldBe listOf<Byte>(1, 2, 3, 1, 2)
        shouldThrow<UnsupportedCryptoException> { RepeatingKdf.deriveKey(byteArrayOf(), byteArrayOf(), 1.bytes) }
    }

    test("ext-register-order: later registrations win, declining providers fall through") {
        registerProviders()
        // --8<-- [start:ext-register-order-use]
        val preferred = PreferredKdf.deriveKey(byteArrayOf(0), byteArrayOf(0), 2.bytes) /* (1)! */
        val fallback = FallbackOnlyKdf.deriveKey(byteArrayOf(0), byteArrayOf(0), 2.bytes) /* (2)! */
        // --8<-- [end:ext-register-order-use]
        preferred.toList() shouldBe listOf<Byte>(2, 2)
        fallback.toList() shouldBe listOf<Byte>(1, 1)
        ServiceLoader.load<KDFOperationProvider>().first() shouldBe LatestProvider
    }
}
