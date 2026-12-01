package at.asitplus.signum.supreme.sign

import at.asitplus.awesn1.*
import at.asitplus.awesn1.crypto.Pkcs8PrivateKeyInfo
import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.crypto.X509SignatureValue
import at.asitplus.io.UVarInt
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.EphemeralSignerConfiguration
import at.asitplus.signum.dsl.InMemorySignerConfiguration
import at.asitplus.signum.dsl.VerifierConfiguration
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.Signature as SignumSignature
import at.asitplus.signum.indispensable.pki.AttributeTypeAndValue
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.TbsCertificate
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import org.kotlincrypto.random.CryptoRand
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.uuid.Uuid

private val Byte.hasHighest get() = (this.countLeadingZeroBits() == 0)
private val ByteArray.hasHighest get() = get(0).hasHighest
private fun byteArrayOfHighest(bit: Boolean) = byteArrayOf(if (bit) 0x80.toByte() else 0x00)

/**
 * We implement our own custom signature scheme! We call it the "cursory signature scheme", because it looks
 * no further than the first bit of the input, and the first bit of the private key (which is only one bit!)
 * XOR them together. Very signature, very secure! Wow!
 */
object CursorySignatureScheme : SignatureAlgorithm {
    // opt out of round-tripping; this is ONLY a good idea if you only accept a single specific canonical encoding!
    override val sourceRepresentation get() = SourceRepresentationStorage()
    val OID = ObjectIdentifier(Uuid.parse("01a00ebe-aa38-733c-ad7e-42442b6a8a35"))
    val ALG = X509AlgorithmIdentifier(OID, null)
    data class Signature(val bit: Boolean) : SignumSignature {
        override val sourceRepresentation = SourceRepresentationStorage()
        override fun equals(other: Any?) = other is Signature && bit == other.bit
        override fun hashCode() = bit.hashCode()
    }
    data class Key(val bit: Boolean) : PublicKey, Signer.WithExportableKey, SignatureVerifier {
        override val sourceRepresentation = SourceRepresentationStorage()
        override fun equals(other: Any?) = other is Key && bit == other.bit
        override fun hashCode() = bit.hashCode()
        companion object {
            val OID = ObjectIdentifier(Uuid.parse("01a00ed6-7067-7149-a548-40aa87ed4bbc"))
            val ALG = X509AlgorithmIdentifier(OID, null)
        }

        override val additionalProperties = mutableMapOf<String, String>()
        override val didCodec: UVarInt get() = error("")
        override val didKeyBytes: ByteArray get() = error("")
        inner class Private : PrivateKey.WithPublicKey {
            override val sourceRepresentation = SourceRepresentationStorage()
            override val publicKey = this@Key
            override fun equals(other: Any?) = other is Private && publicKey == other.publicKey
            override fun hashCode() = publicKey.hashCode()
        }

        @SecretExposure
        override suspend fun exportPrivateKey() = TODO()
        override val publicKey: PublicKey get() = this

        override val signatureAlgorithm: SignatureAlgorithm get() = CursorySignatureScheme
        override suspend fun sign(data: SignatureInput) = SignatureResult.make {
            require(data.format == null)
            val dataHasHighest = data.data.first(ByteArray::isNotEmpty).hasHighest
            Signature(dataHasHighest != this.bit)
        }

        override suspend fun verify(data: SignatureInput, sig: SignumSignature): SignatureVerifier.Success {
            require(sig is CursorySignatureScheme.Signature)
            require(sign(data).signature == sig) { "Invalid signature" }
            return SignatureVerifier.Success
        }

        class Config : EphemeralSignerConfiguration.AlgorithmSpecific() {
            var overrideKey: Boolean? = null
        }
    }
}
val EphemeralSignerConfiguration.cursory get() =
    _algSpecific.option("CURSORY-EXTENSIBILITY-TEST", CursorySignatureScheme.Key::Config)

object CursorySignatureSchemeProvider :
    Asn1SignatureAlgorithmProvider, InMemoryKeysProvider, Asn1PublicKeyFormatProvider, Asn1PrivateKeyFormatProvider,
        SignatureVerifierProvider, SignatureFormatProvider
{

    fun install() {
        ServiceLoader.register<Asn1SignatureAlgorithmProvider>(this)
        ServiceLoader.register<SignatureFormatProvider>(this)
        ServiceLoader.register<Asn1PublicKeyFormatProvider>(this)
        ServiceLoader.register<Asn1PrivateKeyFormatProvider>(this)
        ServiceLoader.register<InMemoryKeysProvider>(this)
        ServiceLoader.register<SignatureVerifierProvider>(this)
    }

    override val knownAlgorithms: Iterable<SignatureAlgorithm> get() = listOf(CursorySignatureScheme)

    override fun encodeToAsn1(value: SignatureAlgorithm): X509AlgorithmIdentifier? =
        CursorySignatureScheme.ALG.takeIf { value == CursorySignatureScheme }

    override fun encodeToAsn1(value: PublicKey): SubjectPublicKeyInfo? =
        (value as? CursorySignatureScheme.Key)?.let {
            SubjectPublicKeyInfo(CursorySignatureScheme.Key.ALG, Asn1BitString(it.bit))
        }

    override fun encodeToAsn1(value: PrivateKey): Pkcs8PrivateKeyInfo? =
        (value as? CursorySignatureScheme.Key.Private)?.let {
            Pkcs8PrivateKeyInfo(CursorySignatureScheme.Key.ALG, Asn1OctetString(byteArrayOfHighest(it.publicKey.bit)))
        }

    override fun encodeToAsn1(value: SignumSignature): X509SignatureValue? =
        (value as? CursorySignatureScheme.Signature)?.let { X509SignatureValue(Asn1BitString(it.bit)) }

    override fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier) =
        CursorySignatureScheme.takeIf { algorithmIdentifier == CursorySignatureScheme.ALG }
    override suspend fun makeEphemeralSigner(config: EphemeralSignerConfiguration): CursorySignatureScheme.Key? {
        val v = config.cursory.v ?: return null
        return CursorySignatureScheme.Key(
            v.overrideKey ?: CryptoRand.nextBytes(ByteArray(1)).hasHighest)
    }

    override suspend fun createSignerForKey(
        algorithm: SignatureAlgorithm,
        privateKey: PrivateKey.WithPublicKey,
        config: InMemorySignerConfiguration
    ): Signer.WithExportableKey? {
        if (algorithm != CursorySignatureScheme) return null
        require (privateKey is CursorySignatureScheme.Key.Private)
        return privateKey.publicKey
    }

    override fun decodeFromAsn1(publicKeyInfo: SubjectPublicKeyInfo): PublicKey? {
        return if (publicKeyInfo.algorithmIdentifier == CursorySignatureScheme.Key.ALG) {
            publicKeyInfo.subjectPublicKey
                .also { require(it.sizeBits == 1L) }
                .get(0)
                .let { CursorySignatureScheme.Key(it) }
        } else null
    }

    override fun decodeFromAsn1(privateKeyInfo: Pkcs8PrivateKeyInfo): PrivateKey? {
        if (privateKeyInfo.version != Pkcs8PrivateKeyInfo.Version.V1) return null
        if (privateKeyInfo.privateKeyAlgorithm != CursorySignatureScheme.Key.ALG) return null
        return CursorySignatureScheme.Key(privateKeyInfo.privateKey.content.hasHighest).Private()
    }

    override fun decodeFromDidKey(codec: UVarInt, keyBytes: ByteArray) = null

    override suspend fun verifierFor(algorithm: SignatureAlgorithm, key: PublicKey, config: VerifierConfiguration): SignatureVerifier? {
        return if (algorithm == CursorySignatureScheme) (key as CursorySignatureScheme.Key) else null
    }

    override fun parseSignature(
        signatureAlgorithm: SignatureAlgorithm,
        signature: X509SignatureValue
    ): SignumSignature? {
        if (signatureAlgorithm != CursorySignatureScheme) return null
        return signature.rawBitString
                .also { require(it.sizeBits == 1L) }
                .let { CursorySignatureScheme.Signature(it[0]) }
    }

    override fun parseSignature(
        x509Algorithm: X509AlgorithmIdentifier,
        signature: X509SignatureValue
    ): SignumSignature? {
        if (x509Algorithm != CursorySignatureScheme.ALG) return null
        return parseSignature(CursorySignatureScheme, signature)
    }
}

val ExtensibilityTest by matrixSuite {

    "Known signature algorithms" {
        // The registry is global per process, so only check containment.
        SignatureAlgorithm.entries.contains(CursorySignatureScheme) shouldBe true
    }

    "X.509 resolution" {
        val algorithm: SignatureAlgorithm = CursorySignatureScheme
        SignatureAlgorithm.fromAsn1(algorithm.asn1.toDer()) shouldBe algorithm
        val key: PublicKey = CursorySignatureScheme.Key(true)
        PublicKey.fromAsn1(key.asn1.toDer()) shouldBe key
        SignatureAlgorithm.fromAsn1(CursorySignatureScheme.ALG) shouldBe CursorySignatureScheme
        val unknownAlgorithm = SignatureAlgorithm.fromAsn1(CursorySignatureScheme.Key.ALG)
        shouldThrow<UnsupportedCryptoException> { unknownAlgorithm.preHashedSignatureFormat }

        val keyWithAlgOid = CursorySignatureScheme.Key(true).asn1.toRepresentation().copy(algorithmIdentifier = CursorySignatureScheme.ALG)
        val unknownKey = PublicKey.fromAsn1(keyWithAlgOid)
        shouldThrow<UnsupportedCryptoException> { unknownKey.didEncoded }
    }

    "Signing" {
        repeat (50) {
            val privateKey = Signer.Ephemeral { cursory {} }
            val publicKey = privateKey.publicKey
            val data = Random.nextBytes(1)
            val signature = privateKey.sign(data).signature
            shouldNotThrowAny { CursorySignatureScheme.verifierFor(publicKey).verify(data, signature) }
        }
    }

    "Certificates" {
        repeat(50) {
            // alternate named/empty subject to cover both code paths
            val useEmptySubject = it % 2 == 0
            val data = Random.nextBytes(1)
            val privateKey = Signer.Ephemeral { cursory {} }
            val theSignature = privateKey.sign(data).signature.asn1.toDer()
            val theCertificate = run {
                val publicKey = privateKey.publicKey
                val certificateName =
                    if (useEmptySubject) Name.EMPTY else Name.fromString("name=JohnDoe,Title=Dr,C=Austria")
                val tbsCertificate = TbsCertificate(
                    serialNumber = BigInteger.ONE,
                    validFrom = Clock.System.now(),
                    validUntil = Clock.System.now() + 60.minutes,
                    signatureAlgorithm = CursorySignatureScheme,
                    publicKey = publicKey,
                    issuerName = certificateName,
                    subjectName = certificateName,
                )
                val signature = privateKey.sign(tbsCertificate.asn1.toDer()).signature
                Certificate(tbsCertificate, signature).asn1.toDer()
            }

            val parsedCertificate = Certificate.fromAsn1(theCertificate)
            parsedCertificate.publicKey shouldBe privateKey.publicKey
            if (!useEmptySubject) {
                val nameAttributes = parsedCertificate.tbsCertificate.subjectName
                    .relativeDistinguishedNames
                    .flatMap { it.attrsAndValues }
                    .associateBy { it.oid }
                fun encodedValue(oid: String) =
                    (nameAttributes.getValue(ObjectIdentifier(oid)) as AttributeTypeAndValue)
                        .asn1.toRepresentation().value.asPrimitive()
                fun stringValue(oid: String) = Asn1String.decodeFromTlv(encodedValue(oid)).value
                encodedValue("2.5.4.41").tag shouldBe Asn1Element.Tag.STRING_UTF8
                encodedValue("2.5.4.12").tag shouldBe Asn1Element.Tag.STRING_UTF8
                encodedValue("2.5.4.6").tag shouldBe Asn1Element.Tag.STRING_PRINTABLE
                stringValue("2.5.4.41") shouldBe "JohnDoe"
                stringValue("2.5.4.12") shouldBe "Dr"
                stringValue("2.5.4.6") shouldBe "Austria"
            }
            val verifier = CursorySignatureScheme.verifierFor(parsedCertificate.publicKey)
            verifier.verify(parsedCertificate) shouldBe SignatureVerifier.Success
            val parsedSignature = SignumSignature.fromAsn1(theSignature)
            verifier.verify(data, parsedSignature) shouldBe SignatureVerifier.Success
        }
    }
}
