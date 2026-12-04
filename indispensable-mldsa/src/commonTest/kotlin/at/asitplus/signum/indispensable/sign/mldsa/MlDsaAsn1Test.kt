package at.asitplus.signum.indispensable.sign.mldsa

import at.asitplus.awesn1.Asn1Null
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.signum.Signum
import at.asitplus.awesn1.Asn1OctetString
import at.asitplus.awesn1.crypto.Pkcs8PrivateKeyInfo
import at.asitplus.awesn1.crypto.X509SignatureValue
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.installIndispensableMlDsa
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldContainAll
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldNotBeInstanceOf
import io.kotest.matchers.types.shouldNotBeSameInstanceAs

val MlDsaAsn1Test by testSuite {
    Signum.installIndispensableMlDsa()

    MlDsaParameterSet.entries.forEach { set ->
        test("${set.jcaName} key and signature ASN.1 round trips") {
            val algorithm = MlDsaSignatureAlgorithm[set]
            val key = MlDsaPublicKey(set, ByteArray(set.publicKeySize) { it.toByte() })
            val signature = MlDsaSignature(ByteArray(set.signatureSize) { it.toByte() })

            PublicKey.fromAsn1(key.asn1.toDer()) shouldBe key
            Signature(algorithm, signature.asn1.toRepresentation()) shouldBe signature
        }

        test("${set.jcaName} signatures render their ASN.1 encoding, like other signatures") {
            val signature = MlDsaSignature(ByteArray(set.signatureSize) { it.toByte() })
            signature.toString() shouldBe "MlDsaSignature(signature=${signature.asn1.toTlv().prettyPrint()})"
        }

        test("${set.jcaName} signature algorithms retain independent ASN.1 sources") {
            val preset = MlDsaSignatureAlgorithm[set]
            val withoutParameters = Signum.Der.encodeToByteArray(X509AlgorithmIdentifier.serializer(), set.algorithmIdentifier)
            val withNull = Signum.Der.encodeToByteArray(
                X509AlgorithmIdentifier.serializer(),
                X509AlgorithmIdentifier(set.oid, Asn1Null),
            )
            val decodedWithoutParameters = SignatureAlgorithm.fromAsn1(withoutParameters)
            val decodedWithNull = SignatureAlgorithm.fromAsn1(withNull)

            decodedWithoutParameters shouldNotBeSameInstanceAs decodedWithNull
            decodedWithoutParameters shouldNotBeSameInstanceAs preset
            decodedWithNull shouldNotBeSameInstanceAs preset
            decodedWithoutParameters shouldBe decodedWithNull
            decodedWithNull shouldBe preset
            decodedWithNull.hashCode() shouldBe decodedWithoutParameters.hashCode()
            decodedWithNull.hashCode() shouldBe preset.hashCode()
            decodedWithoutParameters.asn1.toDer() shouldBe withoutParameters
            decodedWithNull.asn1.toDer() shouldBe withNull
            preset.asn1.toDer() shouldBe withoutParameters
            MlDsaSignatureAlgorithm(set).asn1.toDer() shouldBe withoutParameters

            val other = MlDsaParameterSet.entries.first { it != set }
            decodedWithNull shouldNotBe MlDsaSignatureAlgorithm[other]
            SignatureAlgorithm.fromAsn1(X509AlgorithmIdentifier(set.oid, Asn1.Sequence {}))
                .shouldBeInstanceOf<SignatureAlgorithm.Unknown>()
        }
    }

    test("ML-DSA algorithms are known to SignatureAlgorithm.entries") {
        SignatureAlgorithm.entries shouldContainAll listOf(MlDsaSignatureAlgorithm.ML_DSA_65, MlDsaSignatureAlgorithm.ML_DSA_87)
    }

    MlDsaParameterSet.entries.forEach { set ->
        val seed = ByteArray(MlDsaPrivateKey.SEED_SIZE) { (it + 1).toByte() }
        val expanded = ByteArray(set.expandedPrivateKeySize) { (it * 7).toByte() }

        listOf(
            "seed" to MlDsaPrivateKey.WithoutPublicKey(set, seed, null),
            "expandedKey" to MlDsaPrivateKey.WithoutPublicKey(set, null, expanded),
            "both" to MlDsaPrivateKey.WithoutPublicKey(set, seed, expanded),
        ).forEach { (form, key) ->
            test("${set.jcaName} PKCS#8 private key ($form) round trips") {
                val der = key.asn1.toDer()
                val decoded = PrivateKey.fromAsn1(der).shouldBeInstanceOf<MlDsaPrivateKey.WithoutPublicKey>()
                decoded shouldBe key
                decoded.parameterSet shouldBe set
                decoded.asn1.toDer() shouldBe der
                decoded.toString() shouldNotContain seed.toHexString()
            }
        }

        test("${set.jcaName} PKCS#8 seed form is the RFC 9881 implicitly tagged [0]") {
            val info = MlDsaPrivateKey.WithoutPublicKey(set, seed, null).asn1.toRepresentation()
            info.privateKeyAlgorithm shouldBe set.algorithmIdentifier
            info.privateKey.content shouldBe byteArrayOf(0x80.toByte(), 0x20) + seed
        }

        test("${set.jcaName} malformed PKCS#8 private keys are rejected, not declined") {
            val wrongSeed = Pkcs8PrivateKeyInfo(set.algorithmIdentifier, Asn1OctetString(byteArrayOf(0x80.toByte(), 0x01, 0x00)))
            PrivateKey.fromAsn1(wrongSeed).shouldNotBeInstanceOf<MlDsaPrivateKey>()
            shouldThrow<IllegalArgumentException> { MlDsaAsn1Provider.decodeFromAsn1(wrongSeed) }
                .message shouldBe "Malformed ${set.jcaName} private key"
            shouldThrow<IllegalArgumentException> {
                MlDsaAsn1Provider.decodeFromAsn1(Pkcs8PrivateKeyInfo(X509AlgorithmIdentifier(set.oid, Asn1Null), Asn1OctetString(byteArrayOf(0x80.toByte(), 0x20) + seed)))
            }
        }

        test("${set.jcaName} public key attachment checks the parameter set") {
            val key = MlDsaPrivateKey.WithoutPublicKey(set, seed, null)
            val other = MlDsaParameterSet.entries.first { it != set }
            val publicKey = MlDsaPublicKey(set, ByteArray(set.publicKeySize))
            key.withPublicKey(publicKey).publicKey shouldBe publicKey
            key.withPublicKey(publicKey) shouldBe key
            shouldThrow<IllegalArgumentException> { key.withPublicKey(MlDsaPublicKey(other, ByteArray(other.publicKeySize))) }
            // No derivation provider is installed by Indispensable ML-DSA alone.
            shouldThrow<UnsupportedCryptoException> { key.withPublicKey() }
        }

        test("${set.jcaName} signatures of the wrong length or with parameters are rejected") {
            val algorithm = MlDsaSignatureAlgorithm[set]
            val short = X509SignatureValue(ByteArray(set.signatureSize - 1))
            shouldThrow<IllegalArgumentException> { MlDsaAsn1Provider.parseSignature(algorithm, short) }
            shouldThrow<IllegalArgumentException> { MlDsaAsn1Provider.parseSignature(set.algorithmIdentifier, short) }
            shouldThrow<IllegalArgumentException> {
                MlDsaAsn1Provider.parseSignature(
                    X509AlgorithmIdentifier(set.oid, Asn1.Sequence {}),
                    X509SignatureValue(ByteArray(set.signatureSize)),
                )
            }
        }
    }
}
