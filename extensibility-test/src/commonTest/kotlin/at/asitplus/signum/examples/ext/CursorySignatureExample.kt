package at.asitplus.signum.examples.ext

import at.asitplus.awesn1.Asn1BitString
import at.asitplus.awesn1.Asn1OctetString
import at.asitplus.awesn1.ObjectIdentifier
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
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.TbsCertificate
import at.asitplus.signum.indispensable.Asn1PrivateKeyFormatProvider
import at.asitplus.signum.indispensable.Asn1PublicKeyFormatProvider
import at.asitplus.signum.indispensable.sign.Asn1SignatureAlgorithmProvider
import at.asitplus.signum.indispensable.sign.InMemoryKeysProvider
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.SignatureFormatProvider
import at.asitplus.signum.indispensable.sign.SignatureInput
import at.asitplus.signum.indispensable.sign.SignatureResult
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.SignatureVerifierProvider
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verifier
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import com.ionspin.kotlin.bignum.integer.BigInteger
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlin.time.Duration.Companion.hours
import kotlin.time.Instant
import kotlin.uuid.Uuid
import at.asitplus.signum.indispensable.Signature as SignumSignature

// --8<-- [start:ext-cursory-types]
object CursorySignatureScheme : SignatureAlgorithm {
    override val sourceRepresentation get() = SourceRepresentationStorage() /* (1)! */

    val OID = ObjectIdentifier(Uuid.parse("2b0c3f7a-6d1e-4c55-9d2a-5a1f0e7b1c01"))
    val ALG = X509AlgorithmIdentifier(OID, null) /* (2)! */
}

data class CursorySignature(val bit: Boolean) : Signature {
    override val sourceRepresentation = SourceRepresentationStorage() /* (3)! */
}

data class CursoryPublicKey(val bit: Boolean) : PublicKey {
    override val sourceRepresentation = SourceRepresentationStorage()
    override val additionalProperties = mutableMapOf<String, String>()
    override val didCodec = UVarInt(0xa0a1u)
    override val didKeyBytes get() = byteArrayOf(if (bit) 1 else 0)

    companion object {
        val OID = ObjectIdentifier(Uuid.parse("2b0c3f7a-6d1e-4c55-9d2a-5a1f0e7b1c02"))
        val ALG = X509AlgorithmIdentifier(OID, null)
    }
}

data class CursoryPrivateKey(override val publicKey: CursoryPublicKey) : PrivateKey.WithPublicKey {
    override val sourceRepresentation = SourceRepresentationStorage()
}
// --8<-- [end:ext-cursory-types]

// --8<-- [start:ext-cursory-operations]
private fun SignatureInput.firstBit() = data.first(ByteArray::isNotEmpty)[0] < 0

class CursorySigner(private val key: CursoryPrivateKey) : Signer.WithExportableKey {
    override val publicKey get() = key.publicKey
    override val signatureAlgorithm get() = CursorySignatureScheme

    override suspend fun sign(data: SignatureInput) = SignatureResult.make {
        require(data.format == null) { "The cursory scheme cannot sign pre-hashed input" }
        CursorySignature(data.firstBit() != key.publicKey.bit) /* (1)! */
    }

    @SecretExposure
    override suspend fun exportPrivateKey() = key
}

class CursoryVerifier(override val publicKey: CursoryPublicKey) : SignatureVerifier {
    override val signatureAlgorithm get() = CursorySignatureScheme

    override suspend fun verify(data: SignatureInput, sig: Signature): SignatureVerifier.Success {
        require(sig is CursorySignature) { "Not a cursory signature: ${sig::class.simpleName}" }
        if (sig.bit != (data.firstBit() != publicKey.bit)) throw InvalidSignature("Cursory signature does not verify") /* (2)! */
        return SignatureVerifier.Success
    }
}
// --8<-- [end:ext-cursory-operations]

// --8<-- [start:ext-cursory-config]
class CursoryConfiguration : EphemeralSignerConfiguration.AlgorithmSpecific() {
    var bit: Boolean? = null
}

val EphemeralSignerConfiguration.cursory get() = _algSpecific.option("CURSORY", ::CursoryConfiguration) /* (1)! */
// --8<-- [end:ext-cursory-config]

// --8<-- [start:ext-cursory-formats]
object CursoryFormats : Asn1SignatureAlgorithmProvider, Asn1PublicKeyFormatProvider,
    Asn1PrivateKeyFormatProvider, SignatureFormatProvider { /* (1)! */

    override val knownAlgorithms: Iterable<SignatureAlgorithm> get() = listOf(CursorySignatureScheme) /* (2)! */

    override fun encodeToAsn1(value: SignatureAlgorithm): X509AlgorithmIdentifier? =
        CursorySignatureScheme.ALG.takeIf { value == CursorySignatureScheme } /* (3)! */

    override fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier) =
        CursorySignatureScheme.takeIf { algorithmIdentifier == CursorySignatureScheme.ALG }

    override fun encodeToAsn1(value: PublicKey): SubjectPublicKeyInfo? =
        (value as? CursoryPublicKey)?.let { SubjectPublicKeyInfo(CursoryPublicKey.ALG, Asn1BitString(it.bit)) }

    override fun decodeFromAsn1(publicKeyInfo: SubjectPublicKeyInfo): PublicKey? =
        publicKeyInfo.takeIf { it.algorithmIdentifier == CursoryPublicKey.ALG }
            ?.let { CursoryPublicKey(it.subjectPublicKey.also { bits -> require(bits.sizeBits == 1L) }[0]) }

    override fun decodeFromDidKey(codec: UVarInt, keyBytes: ByteArray) = null

    override fun encodeToAsn1(value: PrivateKey): Pkcs8PrivateKeyInfo? =
        (value as? CursoryPrivateKey)?.let {
            Pkcs8PrivateKeyInfo(CursoryPublicKey.ALG, Asn1OctetString(byteArrayOf(if (it.publicKey.bit) 1 else 0)))
        }

    override fun decodeFromAsn1(privateKeyInfo: Pkcs8PrivateKeyInfo): PrivateKey? =
        privateKeyInfo.takeIf { it.privateKeyAlgorithm == CursoryPublicKey.ALG }
            ?.let { CursoryPrivateKey(CursoryPublicKey(it.privateKey.content[0] != 0.toByte())) }

    override fun encodeToAsn1(value: Signature): X509SignatureValue? =
        (value as? CursorySignature)?.let { X509SignatureValue(Asn1BitString(it.bit)) }

    override fun parseSignature(signatureAlgorithm: SignatureAlgorithm, signature: X509SignatureValue): Signature? =
        signature.takeIf { signatureAlgorithm == CursorySignatureScheme }
            ?.let { CursorySignature(it.rawBitString.also { bits -> require(bits.sizeBits == 1L) }[0]) }

    override fun parseSignature(x509Algorithm: X509AlgorithmIdentifier, signature: X509SignatureValue): Signature? =
        signature.takeIf { x509Algorithm == CursorySignatureScheme.ALG }
            ?.let { parseSignature(CursorySignatureScheme, it) }
}
// --8<-- [end:ext-cursory-formats]

// --8<-- [start:ext-cursory-provider]
object CursoryProvider : InMemoryKeysProvider, SignatureVerifierProvider {

    override suspend fun makeEphemeralSigner(config: EphemeralSignerConfiguration): Signer.WithExportableKey? {
        val options = config.cursory.v ?: return null /* (1)! */
        return CursorySigner(CursoryPrivateKey(CursoryPublicKey(options.bit ?: kotlin.random.Random.nextBoolean())))
    }

    override fun createSignerForKey(
        algorithm: SignatureAlgorithm, privateKey: PrivateKey.WithPublicKey, config: InMemorySignerConfiguration
    ): Signer.WithExportableKey? {
        if (algorithm != CursorySignatureScheme) return null
        require(privateKey is CursoryPrivateKey) { "Not a cursory private key" }
        return CursorySigner(privateKey)
    }

    override fun verifierFor(
        algorithm: SignatureAlgorithm, key: PublicKey, config: VerifierConfiguration
    ): SignatureVerifier? =
        if (algorithm == CursorySignatureScheme) CursoryVerifier(key as CursoryPublicKey) else null
}
// --8<-- [end:ext-cursory-provider]

// --8<-- [start:ext-cursory-register]
fun installCursoryScheme() { /* (1)! */
    ServiceLoader.register<Asn1SignatureAlgorithmProvider>(CursoryFormats)
    ServiceLoader.register<Asn1PublicKeyFormatProvider>(CursoryFormats)
    ServiceLoader.register<Asn1PrivateKeyFormatProvider>(CursoryFormats)
    ServiceLoader.register<SignatureFormatProvider>(CursoryFormats)
    ServiceLoader.register<InMemoryKeysProvider>(CursoryProvider)
    ServiceLoader.register<SignatureVerifierProvider>(CursoryProvider)
}
// --8<-- [end:ext-cursory-register]

@OptIn(SecretExposure::class)
val CursorySignatureExample by testSuite {

    test("ext-cursory-register: the scheme becomes a known signature algorithm") {
        // --8<-- [start:ext-cursory-register-call]
        installCursoryScheme()
        // --8<-- [end:ext-cursory-register-call]
        SignatureAlgorithm.entries.contains(CursorySignatureScheme) shouldBe true
    }

    test("ext-cursory-formats: algorithm, keys and signatures round-trip through ASN.1") {
        installCursoryScheme()
        // --8<-- [start:ext-cursory-asn1]
        val algorithm = SignatureAlgorithm.fromAsn1(CursorySignatureScheme.asn1.toDer()) /* (1)! */
        val publicKey = PublicKey.fromAsn1(CursoryPublicKey(true).asn1.toDer())
        val signature = SignumSignature.fromAsn1(CursorySignature(true).asn1.toDer()) /* (2)! */
        // --8<-- [end:ext-cursory-asn1]
        algorithm shouldBe CursorySignatureScheme
        publicKey shouldBe CursoryPublicKey(true)
        publicKey.sourceRepresentation.toString().isNotEmpty() shouldBe true
        // first bit of the data is set, the key bit is clear: the signature bit is set
        val key = CursoryPublicKey(false)
        CursorySignatureScheme.verifierFor(key).verify(byteArrayOf(0x80.toByte()), signature) shouldBe
                SignatureVerifier.Success
        PrivateKey.fromAsn1(CursoryPrivateKey(CursoryPublicKey(true)).asn1.toDer()) shouldBe
                CursoryPrivateKey(CursoryPublicKey(true))
        // an algorithm identifier that only names a key type is not a signature algorithm
        shouldThrow<UnsupportedCryptoException> {
            SignatureAlgorithm.fromAsn1(CursoryPublicKey.ALG).preHashedSignatureFormat
        }
    }

    test("ext-cursory-sign: ephemeral signer, verifier and tampering") {
        installCursoryScheme()
        // --8<-- [start:ext-cursory-sign]
        val signer = Signer.Ephemeral { cursory { bit = true } } /* (1)! */
        val data = byteArrayOf(0x80.toByte())
        val signature = signer.sign(data).signature

        val verifier = CursorySignatureScheme.verifierFor(signer.publicKey) /* (2)! */
        verifier.verify(data, signature)
        shouldThrow<InvalidSignature> { verifier.verify(byteArrayOf(0x00), signature) }
        // --8<-- [end:ext-cursory-sign]
        signer.shouldBeInstanceOf<CursorySigner>()
        verifier.shouldBeInstanceOf<CursoryVerifier>()
        verifier.verify(data, signature) shouldBe SignatureVerifier.Success
        signer.exportPrivateKey() shouldBe CursoryPrivateKey(CursoryPublicKey(true))
    }

    test("ext-cursory-certificate: an X.509 certificate signed with the cursory scheme") {
        installCursoryScheme()
        // --8<-- [start:ext-cursory-certificate]
        val signer = Signer.Ephemeral { cursory { bit = false } }
        val name = Name.fromString("CN=Cursory Test,C=AT")
        val validFrom = Instant.parse("2025-01-01T00:00:00Z")
        val tbs = TbsCertificate(
            serialNumber = BigInteger.ONE,
            validFrom = validFrom,
            validUntil = validFrom + 24.hours,
            signatureAlgorithm = CursorySignatureScheme,
            publicKey = signer.publicKey,
            issuerName = name,
            subjectName = name,
        )
        val certificate = Certificate(tbs, signer.sign(tbs.asn1.toDer()).signature) /* (1)! */

        val parsed = Certificate.fromAsn1(certificate.asn1.toDer()) /* (2)! */
        parsed.verifier().verify(parsed) /* (3)! */
        // --8<-- [end:ext-cursory-certificate]
        parsed shouldBe certificate
        parsed.signatureAlgorithm shouldBe CursorySignatureScheme
        parsed.publicKey shouldBe signer.publicKey
        parsed.signature shouldBe certificate.signature
        parsed.verifier().verify(parsed) shouldBe SignatureVerifier.Success
        val forged = Certificate(parsed.tbsCertificate, CursorySignature(true))
        shouldThrow<InvalidSignature> { forged.verifier().verify(forged) }
    }
}
