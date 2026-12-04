package at.asitplus.signum.supreme.sign.mldsa

import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.DSL
import at.asitplus.signum.dsl.MlDsaKeyConfiguration
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.TbsCertificate
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPrivateKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.signerFor
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.indispensable.toJcaPrivateKey
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.indispensable.toPrivateKey
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.signum.supreme.installSupremeMlDsa
import at.asitplus.signum.supreme.os.JKSSigningKeyConfiguration
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import kotlin.time.Duration.Companion.hours
import kotlin.time.Instant
import java.security.PublicKey as JcaPublicKey
import java.security.Signature as JcaSignature

private val bc = BouncyCastleProvider()

private fun bcKeyPair(set: MlDsaParameterSet) = KeyPairGenerator.getInstance(set.jcaName, bc).generateKeyPair()

/** A Bouncy Castle key pair as a Signum private key, with the public key derived by Supreme ML-DSA. */
private fun KeyPair.toSignumKey(): MlDsaPrivateKey.WithPublicKey =
    PrivateKey.fromAsn1(private.encoded).shouldBeInstanceOf<MlDsaPrivateKey.WithoutPublicKey>().withPublicKey()

private fun bcVerify(publicKey: JcaPublicKey, message: ByteArray, signature: ByteArray) =
    JcaSignature.getInstance(publicKey.algorithm, bc).run { initVerify(publicKey); update(message); verify(signature) }

/** Interoperability of Supreme ML-DSA on the JVM with Bouncy Castle and the JDK, and the JVM-specific APIs. */
@OptIn(SecretExposure::class)
val MlDsaCommonTest by matrixSuite {
    Signum.installSupremeMlDsa()
    val message = "signum ml-dsa".encodeToByteArray()

    data("SPKI from Bouncy Castle", MlDsaParameterSet.entries, nameFn = { it.jcaName }) - { set ->
        val pair = bcKeyPair(set)
        val decoded by lazy { PublicKey.fromAsn1(pair.public.encoded).shouldBeInstanceOf<MlDsaPublicKey>() }

        "decodes with the parameter set" { decoded.parameterSet shouldBe set }
        "decodes to a raw key of the parameter set's length" { decoded.rawBytes.size shouldBe set.publicKeyLength.bytes.toInt() }
        "re-encodes byte-exactly" { decoded.asn1.toDer() shouldBe pair.public.encoded }
        "decodes to equal values with equal hash codes" - {
            "equal" { PublicKey.fromAsn1(pair.public.encoded) shouldBe decoded }
            "same hashCode" { PublicKey.fromAsn1(pair.public.encoded).hashCode() shouldBe decoded.hashCode() }
        }
        "differs from another key" { decoded shouldNotBe PublicKey.fromAsn1(bcKeyPair(set).public.encoded) }
        "maps from the JCA to the same key" { pair.public.toPublicKey() shouldBe decoded }
        "maps to the JCA with the same encoding" { decoded.toJcaPublicKey().encoded shouldBe pair.public.encoded }
    }

    data("SPKI with NULL parameters", MlDsaParameterSet.entries, nameFn = { it.jcaName }) - { set ->
        val pair = bcKeyPair(set)
        val spki = SubjectPublicKeyInfo.getInstance(pair.public.encoded)
        val withNull = SubjectPublicKeyInfo(AlgorithmIdentifier(spki.algorithm.algorithm, DERNull.INSTANCE), spki.publicKeyData.octets).encoded
        val expected by lazy { PublicKey.fromAsn1(pair.public.encoded) }
        val jdkStyle = object : JcaPublicKey {
            override fun getAlgorithm() = spki.algorithm.algorithm.id
            override fun getFormat() = "X.509"
            override fun getEncoded() = withNull
        }

        "decodes like absent parameters" {
            PublicKey.fromAsn1(withNull) shouldBe expected
        }
        "re-encodes with NULL parameters" {
            PublicKey.fromAsn1(withNull).asn1.toDer() shouldBe withNull
        }
        "maps from the JCA like absent parameters" - {
            "through the JCA mapping provider" { MlDsaJcaMapping.jcaPublicKeyToPublicKey(jdkStyle) shouldBe expected }
            "through toPublicKey" { jdkStyle.toPublicKey() shouldBe expected }
        }
        "verifies signatures" {
            val key = bcKeyPair(set).toSignumKey()
            val withNullKey = PublicKey.fromAsn1(
                SubjectPublicKeyInfo(
                    AlgorithmIdentifier(spki.algorithm.algorithm, DERNull.INSTANCE),
                    SubjectPublicKeyInfo.getInstance(key.publicKey.asn1.toDer()).publicKeyData.octets,
                ).encoded
            )
            val algorithm = MlDsaSignatureAlgorithm[set]
            val signature = algorithm.signerFor(key).sign(message).signature
            algorithm.verifierFor(withNullKey).verify(message, signature) shouldBe SignatureVerifier.Success
        }
    }

    data("signing with an imported Bouncy Castle key", MlDsaParameterSet.entries, nameFn = { it.jcaName }) - { set ->
        val pair = bcKeyPair(set)
        val key by lazy { pair.toSignumKey() }
        val algorithm = MlDsaSignatureAlgorithm[set]

        "produces signatures of the parameter set's length" {
            algorithm.signerFor(key).sign(message).signature.shouldBeInstanceOf<MlDsaSignature>()
                .rawBytes.size shouldBe set.signatureLength.bytes.toInt()
        }
        "produces signatures that Supreme verifies" {
            val signature = algorithm.signerFor(key).sign(message).signature
            algorithm.verifierFor(key.publicKey).verify(message, signature) shouldBe SignatureVerifier.Success
        }
        "produces signatures that Bouncy Castle verifies" {
            val signature = algorithm.signerFor(key).sign(message).signature as MlDsaSignature
            bcVerify(key.publicKey.toJcaPublicKey(), message, signature.rawBytes) shouldBe true
        }
        "produces signatures whose tampering is detected" {
            val signature = algorithm.signerFor(key).sign(message).signature as MlDsaSignature
            val tampered = MlDsaSignature(signature.rawBytes.also { it[17] = (it[17].toInt() xor 1).toByte() })
            shouldThrow<InvalidSignature> { algorithm.verifierFor(key.publicKey).verify(message, tampered) }
        }
        "has no verifier of the other parameter set" {
            val other = MlDsaParameterSet.entries.first { it != set }
            shouldThrow<UnsupportedCryptoException> { MlDsaSignatureAlgorithm[other].verifierFor(key.publicKey) }
        }
    }

    data("JCA private keys", MlDsaParameterSet.entries, nameFn = { it.jcaName }) - { set ->
        val pair = bcKeyPair(set)
        val key by lazy { pair.private.toPrivateKey().shouldBeInstanceOf<MlDsaPrivateKey.WithPublicKey>() }

        "map to a key with the JCA public key" { key.publicKey shouldBe pair.public.toPublicKey() }
        "map back to the JCA with the same encoding" { key.toJcaPrivateKey().encoded shouldBe pair.private.encoded }
        "sign verifiably" {
            val algorithm = MlDsaSignatureAlgorithm[set]
            val signature = algorithm.signerFor(key).sign(message).signature
            algorithm.verifierFor(key.publicKey).verify(message, signature) shouldBe SignatureVerifier.Success
        }
    }

    data("algorithm identifiers", MlDsaParameterSet.entries, nameFn = { it.jcaName }) - { set ->
        val algorithm = MlDsaSignatureAlgorithm[set]
        "encode like Bouncy Castle, without parameters (RFC 9881)" {
            algorithm.asn1.toDer() shouldBe AlgorithmIdentifier(ASN1ObjectIdentifier(set.oid.toString())).encoded
        }
        "decode to the preset" { SignatureAlgorithm.fromAsn1(algorithm.asn1.toDer()) shouldBe algorithm }
    }

    data("self-signed certificates", MlDsaParameterSet.entries, nameFn = { it.jcaName }) - { set ->
        val pair = bcKeyPair(set)
        val key by lazy { pair.toSignumKey() }
        suspend fun certificateDer(): ByteArray {
            val signer = MlDsaSignatureAlgorithm[set].signerFor(key)
            val name = Name.fromString("CN=Signum ML-DSA")
            val start = Instant.parse("2026-01-01T00:00:00Z")
            return signer.sign(
                TbsCertificate(
                    serialNumber = BigInteger.ONE,
                    validFrom = start,
                    validUntil = start + 1.hours,
                    signatureAlgorithm = signer.signatureAlgorithm,
                    publicKey = signer.publicKey,
                    issuerName = name,
                    subjectName = name,
                )
            ).asn1.toDer()
        }

        "re-parse with the key, algorithm and signature type" {
            val reparsed = Certificate.fromAsn1(certificateDer())
            reparsed.publicKey shouldBe key.publicKey
            reparsed.signatureAlgorithm shouldBe MlDsaSignatureAlgorithm[set]
            reparsed.signature.shouldBeInstanceOf<MlDsaSignature>()
        }
        "parse in the JDK with the ML-DSA OID" {
            val jdk = CertificateFactory.getInstance("X.509").generateCertificate(certificateDer().inputStream()) as X509Certificate
            jdk.sigAlgOID shouldBe set.oid.toString()
        }
        "verify with Bouncy Castle" {
            val jdk = CertificateFactory.getInstance("X.509").generateCertificate(certificateDer().inputStream()) as X509Certificate
            jdk.verify(key.publicKey.toJcaPublicKey(), bc)
        }
    }

    data("PKCS#8 from Bouncy Castle", MlDsaParameterSet.entries, nameFn = { it.jcaName }) - { set ->
        val pair = bcKeyPair(set)
        // Bouncy Castle writes the RFC 9881 `both` form without a public key.
        val decoded by lazy { PrivateKey.fromAsn1(pair.private.encoded).shouldBeInstanceOf<MlDsaPrivateKey.WithoutPublicKey>() }

        "decodes in the both form" {
            decoded.seed.shouldNotBeNull()
            decoded.expandedKey.shouldNotBeNull()
        }
        "re-encodes byte-exactly" { decoded.asn1.toDer() shouldBe pair.private.encoded }
        "derives Bouncy Castle's public key" { decoded.withPublicKey().publicKey shouldBe pair.public.toPublicKey() }

        val forms = listOf<Pair<String, (MlDsaPrivateKey) -> MlDsaPrivateKey.WithoutPublicKey>>(
            "seed" to { MlDsaPrivateKey.WithoutPublicKey(set, it.seed, null) },
            "expandedKey" to { MlDsaPrivateKey.WithoutPublicKey(set, null, it.expandedKey) },
        )
        data("reduced to one form", forms, nameFn = { it.first }) - { (_, reduce) ->
            "derives the same public key" { reduce(decoded).withPublicKey().publicKey shouldBe pair.public.toPublicKey() }
            "signs so that Bouncy Castle verifies" {
                val signature = MlDsaSignatureAlgorithm[set].signerFor(reduce(decoded).withPublicKey()).sign(message).signature
                bcVerify(pair.public, message, (signature as MlDsaSignature).rawBytes) shouldBe true
            }
        }
    }

    data("exported ephemeral keys", MlDsaParameterSet.entries, nameFn = { it.jcaName }) - { set ->
        suspend fun exported(): Pair<Signer, MlDsaPrivateKey.WithPublicKey> {
            val signer = Signer.Ephemeral { mlDsa { parameterSet = set } }.shouldBeInstanceOf<Signer.WithExportableKey>()
            return signer to signer.exportPrivateKey().shouldBeInstanceOf<MlDsaPrivateKey.WithPublicKey>()
        }

        "carry the signer's public key" {
            val (signer, key) = exported()
            key.publicKey shouldBe signer.publicKey
        }
        "round trip through PKCS#8" {
            val (_, key) = exported()
            PrivateKey.fromAsn1(key.asn1.toDer()).shouldBeInstanceOf<MlDsaPrivateKey.WithoutPublicKey>() shouldBe key
        }
        "sign verifiably after a PKCS#8 round trip" {
            val (signer, key) = exported()
            val reimported = PrivateKey.fromAsn1(key.asn1.toDer()).shouldBeInstanceOf<MlDsaPrivateKey.WithoutPublicKey>()
            val algorithm = MlDsaSignatureAlgorithm[set]
            val signature = algorithm.signerFor(reimported.withPublicKey()).sign(message).signature
            algorithm.verifierFor(signer.publicKey).verify(message, signature) shouldBe SignatureVerifier.Success
        }
    }

    data("a private key with a foreign public key", MlDsaParameterSet.entries, nameFn = { it.jcaName }) test { set ->
        val key = PrivateKey.fromAsn1(bcKeyPair(set).private.encoded).shouldBeInstanceOf<MlDsaPrivateKey.WithoutPublicKey>()
        val foreign = bcKeyPair(set).public.toPublicKey().shouldBeInstanceOf<MlDsaPublicKey>()
        shouldThrow<UnsupportedCryptoException> { MlDsaSignatureAlgorithm[set].signerFor(key.withPublicKey(foreign)) }
    }

    "the mlDsa DSL option" - {
        "is not selected by default" {
            val defaultConfig = DSL.resolve(::JKSSigningKeyConfiguration, null)
            defaultConfig.ec.v shouldNotBe null
            defaultConfig.mlDsa.v shouldBe null
        }
        "deselects EC and RSA" {
            val config = DSL.resolve(::JKSSigningKeyConfiguration) { mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_87 } }
            config.ec.v shouldBe null
            config.rsa.v shouldBe null
        }
        "carries the parameter set" {
            val config = DSL.resolve(::JKSSigningKeyConfiguration) { mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_87 } }
            config.mlDsa.v.shouldBeInstanceOf<MlDsaKeyConfiguration>().parameterSet shouldBe MlDsaParameterSet.ML_DSA_87
        }
        "defaults to ML-DSA-65" {
            DSL.resolve(::JKSSigningKeyConfiguration) { mlDsa { } }.mlDsa.v.shouldNotBeNull().parameterSet shouldBe MlDsaParameterSet.ML_DSA_65
        }
    }

    "built-in keys still decode with ML-DSA installed" - {
        val ec = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        "from SPKI" { PublicKey.fromAsn1(ec.public.encoded).shouldBeInstanceOf<EcdsaPublicKey>().curve shouldBe ECCurve.SECP_256_R_1 }
        "from the JCA" { ec.public.toPublicKey().shouldBeInstanceOf<EcdsaPublicKey>() }
    }
}
