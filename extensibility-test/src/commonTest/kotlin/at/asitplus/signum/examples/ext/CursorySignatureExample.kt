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
import at.asitplus.signum.Signum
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
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlin.time.Duration.Companion.hours
import kotlin.time.Instant
import kotlin.uuid.Uuid
import at.asitplus.signum.indispensable.Signature as SignumSignature

// --8<-- [start:ext-cursory-types]
/* (1)! */ object CursorySignatureScheme : SignatureAlgorithm {
    /* (2)! */ override val sourceRepresentation get() = SourceRepresentationStorage()

    /* (3)! */ val OID = ObjectIdentifier(Uuid.parse("2b0c3f7a-6d1e-4c55-9d2a-5a1f0e7b1c01"))
    /* (4)! */ val ALG = X509AlgorithmIdentifier(OID, null)
    }

/* (5)! */ data class CursorySignature(val bit: Boolean) : Signature {
    /* (6)! */ override val sourceRepresentation = SourceRepresentationStorage()
    }

/* (7)! */ data class CursoryPublicKey(val bit: Boolean) : PublicKey {
        override val sourceRepresentation = SourceRepresentationStorage()
        override val additionalProperties = mutableMapOf<String, String>()
    /* (8)! */ override val didCodec = UVarInt(0xa0a1u)
    /* (9)! */ override val didKeyBytes get() = byteArrayOf(if (bit) 1 else 0)

        companion object {
        /* (10)! */ val OID = ObjectIdentifier(Uuid.parse("2b0c3f7a-6d1e-4c55-9d2a-5a1f0e7b1c02"))
            val ALG = X509AlgorithmIdentifier(OID, null)
        }
    }

/* (11)! */ data class CursoryPrivateKey(override val publicKey: CursoryPublicKey) : PrivateKey.WithPublicKey {
        override val sourceRepresentation = SourceRepresentationStorage()
    }
// --8<-- [end:ext-cursory-types]

// --8<-- [start:ext-cursory-operations]
/* (1)! */ private fun SignatureInput.firstBit() = data.first(ByteArray::isNotEmpty)[0] < 0

/* (2)! */ class CursorySigner(private val key: CursoryPrivateKey) : Signer.WithExportableKey {
        override val publicKey get() = key.publicKey
        override val signatureAlgorithm get() = CursorySignatureScheme

    /* (3)! */ override suspend fun sign(data: SignatureInput) = SignatureResult.make {
        /* (4)! */ require(data.format == null) { "The cursory scheme cannot sign pre-hashed input" }
        /* (5)! */ CursorySignature(data.firstBit() != key.publicKey.bit)
        }

    /* (6)! */ @SecretExposure
        override suspend fun exportPrivateKey() = key
    }

/* (7)! */ class CursoryVerifier(override val publicKey: CursoryPublicKey) : SignatureVerifier {
        override val signatureAlgorithm get() = CursorySignatureScheme

        override suspend fun verify(data: SignatureInput, sig: Signature): SignatureVerifier.Success {
        /* (8)! */ require(sig is CursorySignature) { "Not a cursory signature: ${sig::class.simpleName}" }
        /* (9)! */ if (sig.bit != (data.firstBit() != publicKey.bit)) throw InvalidSignature("Cursory signature does not verify")
            return SignatureVerifier.Success
        }
    }
// --8<-- [end:ext-cursory-operations]

// --8<-- [start:ext-cursory-config]
/* (1)! */ class CursoryConfiguration : EphemeralSignerConfiguration.AlgorithmSpecific() {
    /* (2)! */ var bit: Boolean? = null
    }

/* (3)! */ val EphemeralSignerConfiguration.cursory get() = _algSpecific.option("CURSORY", ::CursoryConfiguration)
// --8<-- [end:ext-cursory-config]

// --8<-- [start:ext-cursory-formats]
/* (1)! */ object CursoryFormats : Asn1SignatureAlgorithmProvider, Asn1PublicKeyFormatProvider,
        Asn1PrivateKeyFormatProvider, SignatureFormatProvider {

    /* (2)! */ override val knownAlgorithms: Iterable<SignatureAlgorithm> get() = listOf(CursorySignatureScheme)

    /* (3)! */ override fun encodeToAsn1(value: SignatureAlgorithm): X509AlgorithmIdentifier? =
            CursorySignatureScheme.ALG.takeIf { value == CursorySignatureScheme }

    /* (4)! */ override fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier) =
            CursorySignatureScheme.takeIf { algorithmIdentifier == CursorySignatureScheme.ALG }

    /* (5)! */ override fun encodeToAsn1(value: PublicKey): SubjectPublicKeyInfo? =
            (value as? CursoryPublicKey)?.let { SubjectPublicKeyInfo(CursoryPublicKey.ALG, Asn1BitString(it.bit)) }

    /* (6)! */ override fun decodeFromAsn1(publicKeyInfo: SubjectPublicKeyInfo): PublicKey? =
            publicKeyInfo.takeIf { it.algorithmIdentifier == CursoryPublicKey.ALG }
                ?.let { CursoryPublicKey(it.subjectPublicKey.also { bits -> require(bits.sizeBits == 1L) }[0]) }

    /* (7)! */ override fun decodeFromDidKey(codec: UVarInt, keyBytes: ByteArray) = null

    /* (8)! */ override fun encodeToAsn1(value: PrivateKey): Pkcs8PrivateKeyInfo? =
            (value as? CursoryPrivateKey)?.let {
                Pkcs8PrivateKeyInfo(CursoryPublicKey.ALG, Asn1OctetString(byteArrayOf(if (it.publicKey.bit) 1 else 0)))
            }

    /* (9)! */ override fun decodeFromAsn1(privateKeyInfo: Pkcs8PrivateKeyInfo): PrivateKey? =
            privateKeyInfo.takeIf { it.privateKeyAlgorithm == CursoryPublicKey.ALG }
                ?.let { CursoryPrivateKey(CursoryPublicKey(it.privateKey.content[0] != 0.toByte())) }

    /* (10)! */ override fun encodeToAsn1(value: Signature): X509SignatureValue? =
            (value as? CursorySignature)?.let { X509SignatureValue(Asn1BitString(it.bit)) }

    /* (11)! */ override fun parseSignature(signatureAlgorithm: SignatureAlgorithm, signature: X509SignatureValue): Signature? =
            signature.takeIf { signatureAlgorithm == CursorySignatureScheme }
                ?.let { CursorySignature(it.rawBitString.also { bits -> require(bits.sizeBits == 1L) }[0]) }

    /* (12)! */ override fun parseSignature(x509Algorithm: X509AlgorithmIdentifier, signature: X509SignatureValue): Signature? =
            signature.takeIf { x509Algorithm == CursorySignatureScheme.ALG }
                ?.let { parseSignature(CursorySignatureScheme, it) }
    }
// --8<-- [end:ext-cursory-formats]

// --8<-- [start:ext-cursory-provider]
/* (1)! */ object CursoryProvider : InMemoryKeysProvider, SignatureVerifierProvider {

        override suspend fun makeEphemeralSigner(config: EphemeralSignerConfiguration): Signer.WithExportableKey? {
        /* (2)! */ val options = config.cursory.v ?: return null
        /* (3)! */ return CursorySigner(CursoryPrivateKey(CursoryPublicKey(options.bit ?: kotlin.random.Random.nextBoolean())))
        }

        override suspend fun createSignerForKey(
            algorithm: SignatureAlgorithm, privateKey: PrivateKey.WithPublicKey, config: InMemorySignerConfiguration
        ): Signer.WithExportableKey? {
        /* (4)! */ if (algorithm != CursorySignatureScheme) return null
        /* (5)! */ require(privateKey is CursoryPrivateKey) { "Not a cursory private key" }
            return CursorySigner(privateKey)
        }

        override suspend fun verifierFor(
            algorithm: SignatureAlgorithm, key: PublicKey, config: VerifierConfiguration
        ): SignatureVerifier? =
        /* (6)! */ if (algorithm == CursorySignatureScheme) CursoryVerifier(key as CursoryPublicKey) else null
    }
// --8<-- [end:ext-cursory-provider]

// --8<-- [start:ext-cursory-register]
/* (1)! */ fun Signum.installCursory() {
    /* (2)! */ ServiceLoader.register<Asn1SignatureAlgorithmProvider>(CursoryFormats)
        ServiceLoader.register<Asn1PublicKeyFormatProvider>(CursoryFormats)
        ServiceLoader.register<Asn1PrivateKeyFormatProvider>(CursoryFormats)
        ServiceLoader.register<SignatureFormatProvider>(CursoryFormats)
    /* (3)! */ ServiceLoader.register<InMemoryKeysProvider>(CursoryProvider)
        ServiceLoader.register<SignatureVerifierProvider>(CursoryProvider)
    }
// --8<-- [end:ext-cursory-register]

private suspend fun cursorySigner(keyBit: Boolean) = Signer.Ephemeral { cursory { bit = keyBit } }

/** The certificate of the certificate example: self-issued and signed by [signer] with the cursory scheme. */
private suspend fun cursoryCertificate(signer: Signer): Certificate {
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
    return Certificate(tbs, signer.sign(tbs.asn1.toDer()).signature)
}

@OptIn(SecretExposure::class)
val CursorySignatureExample by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    // --8<-- [start:ext-cursory-register-call]
/* (1)! */ Signum.installCursory()
    // --8<-- [end:ext-cursory-register-call]

    "The installed scheme is a known signature algorithm" {
        SignatureAlgorithm.entries.contains(CursorySignatureScheme) shouldBe true
    }

    "The cursory scheme in ASN.1" - {
        "decodes the algorithm, a public key and a verifiable signature from DER" {
            // --8<-- [start:ext-cursory-asn1]
        /* (1)! */ val algorithm = SignatureAlgorithm.fromAsn1(CursorySignatureScheme.asn1.toDer())
        /* (2)! */ algorithm shouldBe CursorySignatureScheme
        /* (3)! */ val publicKey = PublicKey.fromAsn1(CursoryPublicKey(true).asn1.toDer())
            publicKey shouldBe CursoryPublicKey(true)
        /* (4)! */ val signature = SignumSignature.fromAsn1(CursorySignature(true).asn1.toDer())
            // --8<-- [end:ext-cursory-asn1]
            // first bit of the data is set, the key bit is clear: the signature bit is set
            val key = CursoryPublicKey(false)
            CursorySignatureScheme.verifierFor(key).verify(byteArrayOf(0x80.toByte()), signature) shouldBe
                    SignatureVerifier.Success
        }
        "keeps the source representation of a decoded public key" {
            val publicKey = PublicKey.fromAsn1(CursoryPublicKey(true).asn1.toDer())
            publicKey.sourceRepresentation.toString().isNotEmpty() shouldBe true
        }
        "round-trips a private key" {
            PrivateKey.fromAsn1(CursoryPrivateKey(CursoryPublicKey(true)).asn1.toDer()) shouldBe
                    CursoryPrivateKey(CursoryPublicKey(true))
        }
        "an algorithm identifier that only names a key type is no signature algorithm" {
            shouldThrow<UnsupportedCryptoException> {
                SignatureAlgorithm.fromAsn1(CursoryPublicKey.ALG).preHashedSignatureFormat
            }
        }
    }

    "An ephemeral cursory signer" - {
        "signs data its verifier accepts, and the verifier rejects other data" {
            // --8<-- [start:ext-cursory-sign]
        /* (1)! */ val signer = Signer.Ephemeral { cursory { bit = true } }
        /* (2)! */ val data = byteArrayOf(0x80.toByte())
        /* (3)! */ val signature = signer.sign(data).signature

        /* (4)! */ val verifier = CursorySignatureScheme.verifierFor(signer.publicKey)
        /* (5)! */ verifier.verify(data, signature)
        /* (6)! */ shouldThrow<InvalidSignature> { verifier.verify(byteArrayOf(0x00), signature) }
            // --8<-- [end:ext-cursory-sign]
            verifier.verify(data, signature) shouldBe SignatureVerifier.Success
        }
        "is a CursorySigner" {
            cursorySigner(true).shouldBeInstanceOf<CursorySigner>()
        }
        "has a CursoryVerifier for its public key" {
            CursorySignatureScheme.verifierFor(cursorySigner(true).publicKey).shouldBeInstanceOf<CursoryVerifier>()
        }
        "exports the private key of its configured bit" {
            cursorySigner(true).exportPrivateKey() shouldBe CursoryPrivateKey(CursoryPublicKey(true))
        }
    }

    "An X.509 certificate signed with the cursory scheme" - {
        "parses back to itself and verifies" {
            // --8<-- [start:ext-cursory-certificate]
        /* (1)! */ val signer = Signer.Ephemeral { cursory { bit = false } }
        /* (2)! */ val name = Name.fromString("CN=Cursory Test,C=AT")
        /* (3)! */ val validFrom = Instant.parse("2025-01-01T00:00:00Z")
        /* (4)! */ val tbs = TbsCertificate(
                serialNumber = BigInteger.ONE,
                validFrom = validFrom,
                validUntil = validFrom + 24.hours,
            /* (5)! */ signatureAlgorithm = CursorySignatureScheme,
                publicKey = signer.publicKey,
                issuerName = name,
                subjectName = name,
            )
        /* (6)! */ val certificate = Certificate(tbs, signer.sign(tbs.asn1.toDer()).signature)

        /* (7)! */ val parsed = Certificate.fromAsn1(certificate.asn1.toDer())
        /* (8)! */ parsed shouldBe certificate
        /* (9)! */ parsed.verifier().verify(parsed)
            // --8<-- [end:ext-cursory-certificate]
            parsed shouldBe certificate
            parsed.verifier().verify(parsed) shouldBe SignatureVerifier.Success
        }
        "names the cursory scheme as its signature algorithm" {
            val certificate = cursoryCertificate(cursorySigner(false))
            Certificate.fromAsn1(certificate.asn1.toDer()).signatureAlgorithm shouldBe CursorySignatureScheme
        }
        "carries the signer's public key" {
            val signer = cursorySigner(false)
            Certificate.fromAsn1(cursoryCertificate(signer).asn1.toDer()).publicKey shouldBe signer.publicKey
        }
        "keeps its signature through DER" {
            val certificate = cursoryCertificate(cursorySigner(false))
            Certificate.fromAsn1(certificate.asn1.toDer()).signature shouldBe certificate.signature
        }
        "fails verification with a forged signature" {
            val parsed = Certificate.fromAsn1(cursoryCertificate(cursorySigner(false)).asn1.toDer())
            val forged = Certificate(parsed.tbsCertificate, CursorySignature(true))
            shouldThrow<InvalidSignature> { forged.verifier().verify(forged) }
        }
    }
}
