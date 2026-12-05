package at.asitplus.signum.indispensable.sign.mldsa

import at.asitplus.awesn1.Asn1BitString
import at.asitplus.awesn1.Asn1Null
import at.asitplus.awesn1.Asn1OctetString
import at.asitplus.awesn1.crypto.Pkcs8PrivateKeyInfo
import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.crypto.X509SignatureValue
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.installIndispensableMlDsa
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldContainAll
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldNotContain
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldNotBeInstanceOf
import io.kotest.matchers.types.shouldNotBeSameInstanceAs
import io.kotest.property.Arb
import io.kotest.property.arbitrary.byte
import io.kotest.property.arbitrary.byteArray
import io.kotest.property.arbitrary.constant
import io.kotest.property.arbitrary.filter
import io.kotest.property.arbitrary.int

private val MlDsaParameterSet.publicKeyBytes get() = publicKeyLength.bytes.toInt()
private val MlDsaParameterSet.signatureBytes get() = signatureLength.bytes.toInt()
private val MlDsaParameterSet.expandedKeyBytes get() = expandedPrivateKeyLength.bytes.toInt()

/** Lengths from 0 to twice [length], except [length] itself. */
private fun wrongLengths(length: Int) = Arb.int(0..2 * length).filter { it != length }

private fun MlDsaParameterSet.other() = MlDsaParameterSet.entries.first { it != this }

val MlDsaAsn1Test by matrixSuite {
    Signum.installIndispensableMlDsa()

    "SignatureAlgorithm.entries contains the ML-DSA presets" {
        SignatureAlgorithm.entries shouldContainAll listOf(MlDsaSignatureAlgorithm.ML_DSA_65, MlDsaSignatureAlgorithm.ML_DSA_87)
    }

    data("public keys", MlDsaParameterSet.entries, nameFn = { it.jcaName }) - { set ->
        property(
            "round trip through SubjectPublicKeyInfo",
            Arb.byteArray(Arb.constant(set.publicKeyBytes), Arb.byte()),
            iterations = 16,
            nameFn = { "key ${it.toHexString().take(16)}…" },
        ) test { raw ->
            val key = MlDsaPublicKey(set, raw)
            PublicKey.fromAsn1(key.asn1.toDer()) shouldBe key
        }

        property("of the wrong length are rejected on construction", wrongLengths(set.publicKeyBytes), iterations = 32) test { length ->
            shouldThrow<IllegalArgumentException> { MlDsaPublicKey(set, ByteArray(length)) }
        }

        property("of the wrong length are rejected when decoded", wrongLengths(set.publicKeyBytes), iterations = 32) test { length ->
            val spki = SubjectPublicKeyInfo(set.algorithmIdentifier, Asn1BitString(ByteArray(length)))
            shouldThrow<IllegalArgumentException> { MlDsaAsn1Provider.decodeFromAsn1(spki) }
        }
    }

    data("signatures", MlDsaParameterSet.entries, nameFn = { it.jcaName }) - { set ->
        val algorithm = MlDsaSignatureAlgorithm[set]
        val signature = MlDsaSignature(ByteArray(set.signatureBytes) { it.toByte() })

        property(
            "round trip through their ASN.1 encoding",
            Arb.byteArray(Arb.constant(set.signatureBytes), Arb.byte()),
            iterations = 16,
            nameFn = { "signature ${it.toHexString().take(16)}…" },
        ) test { raw ->
            val random = MlDsaSignature(raw)
            Signature(algorithm, random.asn1.toRepresentation()) shouldBe random
        }

        "render their ASN.1 encoding, like other signatures" {
            signature.toString() shouldBe "MlDsaSignature(signature=${signature.asn1.toTlv().prettyPrint()})"
        }

        property("of the wrong length are rejected", wrongLengths(set.signatureBytes), iterations = 32) - { length ->
            val value = X509SignatureValue(ByteArray(length))
            "for the signature algorithm" {
                shouldThrow<IllegalArgumentException> { MlDsaAsn1Provider.parseSignature(algorithm, value) }
            }
            "for the X.509 algorithm identifier" {
                shouldThrow<IllegalArgumentException> { MlDsaAsn1Provider.parseSignature(set.algorithmIdentifier, value) }
            }
        }

        "with algorithm parameters other than NULL are rejected" {
            shouldThrow<IllegalArgumentException> {
                MlDsaAsn1Provider.parseSignature(
                    X509AlgorithmIdentifier(set.oid, Asn1.Sequence {}),
                    X509SignatureValue(ByteArray(set.signatureBytes)),
                )
            }
        }
    }

    data("signature algorithms", MlDsaParameterSet.entries, nameFn = { it.jcaName }) - { set ->
        val preset = MlDsaSignatureAlgorithm[set]
        val withoutParameters = Signum.Der.encodeToByteArray(X509AlgorithmIdentifier.serializer(), set.algorithmIdentifier)
        val withNull = Signum.Der.encodeToByteArray(
            X509AlgorithmIdentifier.serializer(),
            X509AlgorithmIdentifier(set.oid, Asn1Null),
        )

        "decoded without parameters" - {
            val decoded = SignatureAlgorithm.fromAsn1(withoutParameters)
            "is a distinct instance from the preset" { decoded shouldNotBeSameInstanceAs preset }
            "equals the preset" { decoded shouldBe preset }
            "has the preset's hashCode" { decoded.hashCode() shouldBe preset.hashCode() }
            "re-encodes without parameters" { decoded.asn1.toDer() shouldBe withoutParameters }
        }

        "decoded with NULL parameters" - {
            val decoded = SignatureAlgorithm.fromAsn1(withNull)
            "is a distinct instance from the preset" { decoded shouldNotBeSameInstanceAs preset }
            "is a distinct instance from one decoded without parameters" {
                decoded shouldNotBeSameInstanceAs SignatureAlgorithm.fromAsn1(withoutParameters)
            }
            "equals the preset" { decoded shouldBe preset }
            "equals one decoded without parameters" { decoded shouldBe SignatureAlgorithm.fromAsn1(withoutParameters) }
            "has the preset's hashCode" { decoded.hashCode() shouldBe preset.hashCode() }
            "re-encodes with NULL" { decoded.asn1.toDer() shouldBe withNull }
            "differs from the other parameter set's preset" { decoded shouldNotBe MlDsaSignatureAlgorithm[set.other()] }
        }

        "newly constructed" - {
            "the preset encodes without parameters" { preset.asn1.toDer() shouldBe withoutParameters }
            "a new instance encodes without parameters" { MlDsaSignatureAlgorithm(set).asn1.toDer() shouldBe withoutParameters }
        }

        "with parameters other than NULL decode as unknown algorithms" {
            SignatureAlgorithm.fromAsn1(X509AlgorithmIdentifier(set.oid, Asn1.Sequence {}))
                .shouldBeInstanceOf<SignatureAlgorithm.Unknown>()
        }
    }

    data("private keys", MlDsaParameterSet.entries, nameFn = { it.jcaName }) - { set ->
        val seed = ByteArray(MlDsaPrivateKey.SEED_SIZE) { (it + 1).toByte() }
        val expanded = ByteArray(set.expandedKeyBytes) { (it * 7).toByte() }

        val forms = listOf(
            "seed" to MlDsaPrivateKey.WithoutPublicKey(set, seed, null),
            "expandedKey" to MlDsaPrivateKey.WithoutPublicKey(set, null, expanded),
            "both" to MlDsaPrivateKey.WithoutPublicKey(set, seed, expanded),
        )
        data("PKCS#8 form", forms, nameFn = { it.first }) - { (_, key) ->
            val der = key.asn1.toDer()
            "decodes to an equal key" {
                PrivateKey.fromAsn1(der).shouldBeInstanceOf<MlDsaPrivateKey.WithoutPublicKey>() shouldBe key
            }
            "decodes with the parameter set" {
                PrivateKey.fromAsn1(der).shouldBeInstanceOf<MlDsaPrivateKey>().parameterSet shouldBe set
            }
            "re-encodes byte-exactly" { PrivateKey.fromAsn1(der).asn1.toDer() shouldBe der }
            "renders no key material" { PrivateKey.fromAsn1(der).toString() shouldNotContain seed.toHexString() }
        }

        "PKCS#8 seed form" - {
            val info = MlDsaPrivateKey.WithoutPublicKey(set, seed, null).asn1.toRepresentation()
            "has the algorithm identifier without parameters" { info.privateKeyAlgorithm shouldBe set.algorithmIdentifier }
            "is the RFC 9881 implicitly tagged [0]" { info.privateKey.content shouldBe byteArrayOf(0x80.toByte(), 0x20) + seed }
        }

        "malformed PKCS#8" - {
            val wrongSeed = Pkcs8PrivateKeyInfo(set.algorithmIdentifier, Asn1OctetString(byteArrayOf(0x80.toByte(), 0x01, 0x00)))
            "does not decode to an ML-DSA key through the registry" {
                PrivateKey.fromAsn1(wrongSeed).shouldNotBeInstanceOf<MlDsaPrivateKey>()
            }
            "is rejected, not declined, by the ML-DSA provider" {
                shouldThrow<IllegalArgumentException> { MlDsaAsn1Provider.decodeFromAsn1(wrongSeed) }
                    .message shouldBe "Malformed ${set.jcaName} private key"
            }
        }

        "public key attachment" - {
            val key = MlDsaPrivateKey.WithoutPublicKey(set, seed, null)
            val publicKey = MlDsaPublicKey(set, ByteArray(set.publicKeyBytes))
            "carries the attached key" { key.withPublicKey(publicKey).publicKey shouldBe publicKey }
            "keeps the private key equal" { key.withPublicKey(publicKey) shouldBe key }
            "rejects a key of another parameter set" {
                val other = set.other()
                shouldThrow<IllegalArgumentException> { key.withPublicKey(MlDsaPublicKey(other, ByteArray(other.publicKeyBytes))) }
            }
            "cannot derive the public key without a derivation provider" {
                // No derivation provider is installed by Indispensable ML-DSA alone.
                shouldThrow<UnsupportedCryptoException> { key.withPublicKey() }
            }
        }

        property("seeds of the wrong length are rejected", wrongLengths(MlDsaPrivateKey.SEED_SIZE), iterations = 16) test { length ->
            shouldThrow<IllegalArgumentException> { MlDsaPrivateKey.WithoutPublicKey(set, ByteArray(length), null) }
        }

        property("expanded keys of the wrong length are rejected", wrongLengths(set.expandedKeyBytes), iterations = 16) test { length ->
            shouldThrow<IllegalArgumentException> { MlDsaPrivateKey.WithoutPublicKey(set, null, ByteArray(length)) }
        }
    }
}
