package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaSignature
import at.asitplus.signum.indispensable.sourceFormat
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeSameInstanceAs
import io.kotest.property.Arb
import io.kotest.property.arbitrary.byte
import io.kotest.property.arbitrary.byteArray
import io.kotest.property.arbitrary.filter
import io.kotest.property.arbitrary.int
import io.kotest.property.arbitrary.map
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.serializer
import kotlin.random.Random

/** Every built-in algorithm that is no signature algorithm: MACs, content encryption, hashes and HPKE. */
private val nonSignatureAlgorithms: List<CoseAlgorithm> = (CoseAlgorithm.MAC.entries + CoseAlgorithm.SymmetricEncryption.entries +
        CoseAlgorithm.Hash.entries + CoseAlgorithm.HPKE.entries).toList()

private val builtInSignatureAlgorithms = IndispensableCoseSignatureAlgorithms.knownCoseAlgorithms.toList()

private val CoseAlgorithm.Signature.label get() = "$this ($coseValue)"

/** The curve an ECDSA signature of [this] is made on: the required one, or P-256 for curveless algorithms. */
private val CoseAlgorithm.Signature.sampleCurve: ECCurve
    get() = (algorithm as EcdsaAlgorithm).requiredCurve ?: ECCurve.SECP_256_R_1

/** A random, constructed (source-less) signature of the scheme of [algorithm]. */
private fun sampleSignature(algorithm: CoseAlgorithm.Signature): Signature = when (algorithm.algorithm) {
    is EcdsaAlgorithm -> {
        val length = algorithm.sampleCurve.scalarLength.bytes.toInt()
        // nonzero leading bytes keep r and s positive and of full length
        EcdsaSignature.fromP1363Bytes(algorithm.sampleCurve, Random.nextBytes(2 * length).also {
            it[0] = 0x7F; it[length] = 0x7F
        })
    }

    else -> RsaSignature(Random.nextBytes(256).also { it[0] = 0x7F })
}

private fun decode(bytes: ByteArray, algorithm: CoseAlgorithm?) =
    COSE.getSignature(algorithm, bytes)

private val ecdsaCurveBound = builtInSignatureAlgorithms.filter { (it.algorithm as? EcdsaAlgorithm)?.requiredCurve != null }
private val ecdsaCurveless = builtInSignatureAlgorithms.filter { (it.algorithm as? EcdsaAlgorithm)?.requiredCurve == null && it.algorithm is EcdsaAlgorithm }

val CoseSignatureProviderTest by matrixSuite {

    data("built-in signature values", builtInSignatureAlgorithms, nameFn = { it.label }) - { algorithm ->
        val constructed = sampleSignature(algorithm)
        val bytes = constructed.coseBytes
        val decoded = decode(bytes, algorithm)

        "a decoded signature equals the constructed one" {
            decoded shouldBe constructed
            decoded.hashCode() shouldBe constructed.hashCode()
        }
        "a decoded signature retains its CoseSignatureValue" {
            decoded.sourceFormat shouldBe "CoseSignatureValue"
        }
        "a constructed signature has no source" {
            constructed.sourceFormat shouldBe "<no source>"
        }
        "a decoded signature re-encodes to the received bytes" {
            decoded.coseBytes shouldBe bytes
        }
        "the X.509 form is computed fresh without losing the COSE source" {
            decoded.asn1.toDer() shouldBe constructed.asn1.toDer()
            decoded.sourceFormat shouldBe "CoseSignatureValue"
            decoded.coseBytes shouldBe bytes
        }
        "coseBytes returns a copy" {
            val copy = decoded.coseBytes
            copy[0] = (copy[0] + 1).toByte()
            decoded.coseBytes shouldBe bytes
        }
        "the built-in algorithm is part of the entries" {
            CoseAlgorithm.Signature.entries.any { it === algorithm } shouldBe true
        }
        "the identifier decodes to the built-in algorithm" {
            val cbor = coseCompliantSerializer.encodeToByteArray(Int.serializer(), algorithm.coseValue)
            coseCompliantSerializer.decodeFromByteArray(CoseAlgorithmSerializer, cbor) shouldBeSameInstanceAs algorithm
        }
        "the signature algorithm maps back to the built-in algorithm" {
            algorithm.algorithm.toCoseAlgorithm() shouldBeSameInstanceAs algorithm
        }
        "the built-in provider claims the signature algorithm as the built-in algorithm" {
            IndispensableCoseSignatureAlgorithms.encodeToCose(algorithm.algorithm) shouldBeSameInstanceAs algorithm
        }
    }

    data("curve-bound ECDSA rejects at decode", ecdsaCurveBound, nameFn = { it.label }) - { algorithm ->
        val length = 2 * algorithm.sampleCurve.scalarLength.bytes.toInt()
        "a DER signature" {
            val der = sampleSignature(algorithm).asn1.toRepresentation().rawBytes
            shouldThrow<SerializationException> { decode(der, algorithm) }
        }
        property(
            "a signature of the wrong length",
            Arb.int(0..2 * length).filter { it != length },
            iterations = 32,
        ) test { wrongLength ->
            shouldThrow<SerializationException> { decode(ByteArray(wrongLength) { 0x11 }, algorithm) }
        }
    }

    data("curveless ECDSA", ecdsaCurveless, nameFn = { it.label }) - { algorithm ->
        property(
            "decodes every even length",
            Arb.int(1..80).map { 2 * it },
            iterations = 32,
        ) test { length ->
            val decoded = decode(ByteArray(length) { 0x11 }, algorithm)
            (decoded as EcdsaSignature.DefiniteLength).scalarByteLength shouldBe (length / 2).toUInt()
        }
        property(
            "rejects every odd length at decode",
            Arb.int(0..80).map { 2 * it + 1 },
            iterations = 32,
        ) test { length ->
            shouldThrow<SerializationException> { decode(ByteArray(length) { 0x11 }, algorithm) }
        }
    }

    "RSA signature values are decoded verbatim" - {
        property(
            "short and zero-prefixed values keep their bytes",
            Arb.byteArray(Arb.int(1..300), Arb.byte()).map { byteArrayOf(0) + it },
            iterations = 32,
        ) test { bytes ->
            val decoded = decode(bytes, CoseAlgorithm.Signature.RS256)
            (decoded as RsaSignature).rawBytes shouldBe bytes
            decoded.coseBytes shouldBe bytes
        }
    }

    "an indefinite-length ECDSA signature cannot be encoded" {
        val signature = sampleSignature(CoseAlgorithm.Signature.ES256) as EcdsaSignature
        shouldThrow<UnsupportedCryptoException> { EcdsaSignature.fromRS(signature.r, signature.s).coseBytes }
    }

    "an algorithm that is no signature algorithm" - {
        data(nonSignatureAlgorithms, nameFn = { "$it (${it.identifier}) is rejected with SerializationException, as in josef" }) test { algorithm ->
            shouldThrow<SerializationException> { decode(ByteArray(32), algorithm) }
        }
    }

    "a missing algorithm is rejected with SerializationException" {
        shouldThrow<SerializationException> { decode(ByteArray(64), null) }
    }

    "unknown identifiers are rejected with SerializationException" - {
        data(listOf(-65000, -48, 0, 1_000_000), nameFn = { it.toString() }) test { identifier ->
            val cbor = coseCompliantSerializer.encodeToByteArray(Int.serializer(), identifier)
            shouldThrow<SerializationException> { coseCompliantSerializer.decodeFromByteArray(CoseAlgorithmSerializer, cbor) }
        }
    }

    "signature algorithms without a COSE identifier" - {
        data(
            listOf(
                "non-default RSA-PSS salt length" to RsaAlgorithm(RsaAlgorithm.Parameters.PssPadded(Digest.SHA256, saltLength = 20u)),
                "RSA-PSS with SHA-1" to RsaAlgorithm(RsaAlgorithm.Parameters.PssPadded(Digest.SHA1)),
                "ECDSA with SHA-1" to EcdsaAlgorithm(Digest.SHA1),
                "ECDSA with SHA-256 on P-384" to EcdsaAlgorithm(Digest.SHA256, ECCurve.SECP_384_R_1),
            ),
            nameFn = { it.first },
        ) - { (_, algorithm) ->
            "are declined by the built-in provider" {
                IndispensableCoseSignatureAlgorithms.encodeToCose(algorithm).shouldBeNull()
            }
            "are rejected by toCoseAlgorithm" {
                shouldThrow<UnsupportedCryptoException> { algorithm.toCoseAlgorithm() }
            }
        }
    }

    "entries list the non-providerized families first" {
        val all = CoseAlgorithm.entries.toList()
        val firstSignature = all.indexOfFirst { it is CoseAlgorithm.Signature }
        all.drop(firstSignature).all { it is CoseAlgorithm.Signature } shouldBe true
        CoseAlgorithm.Signature.entries.toList() shouldContainExactly builtInSignatureAlgorithms
        CoseAlgorithm.DataIntegrity.entries.toList() shouldContainExactly
                CoseAlgorithm.MAC.entries.toList() + builtInSignatureAlgorithms
    }

    "CoseSignatureValue" - {
        "copies its input" {
            val input = byteArrayOf(1, 2, 3)
            val value = CoseSignatureValue(input)
            input[0] = 9
            value.bytes shouldBe byteArrayOf(1, 2, 3)
        }
        "copies its output" {
            val value = CoseSignatureValue(byteArrayOf(1, 2, 3))
            value.bytes[0] = 9
            value.bytes shouldBe byteArrayOf(1, 2, 3)
        }
        "equals another value with the same bytes" {
            CoseSignatureValue(byteArrayOf(1, 2)) shouldBe CoseSignatureValue(byteArrayOf(1, 2))
            CoseSignatureValue(byteArrayOf(1, 2)).hashCode() shouldBe CoseSignatureValue(byteArrayOf(1, 2)).hashCode()
        }
        "differs from a value with other bytes" {
            CoseSignatureValue(byteArrayOf(1, 2)) shouldNotBe CoseSignatureValue(byteArrayOf(2, 1))
        }
        "prints its bytes" {
            CoseSignatureValue(byteArrayOf(0x0A, 0x1B)).toString() shouldBe "CoseSignatureValue(0a1b)"
        }
    }

    "COSE keys still serialize" - {
        val curve = CoseEllipticCurve.P256
        data(
            listOf(
                "EC2 with y coordinate" to CoseKey(
                    CoseKeyType.EC2, keyId = byteArrayOf(1), algorithm = CoseAlgorithm.Signature.ES256,
                    keyParams = CoseKeyParams.EcYByteArrayParams(curve, ByteArray(32) { 1 }, ByteArray(32) { 2 }),
                ),
                "RSA" to CoseKey(
                    CoseKeyType.RSA, keyId = byteArrayOf(2), algorithm = CoseAlgorithm.Signature.PS256,
                    keyParams = CoseKeyParams.RsaParams(n = ByteArray(256) { 3 }, e = byteArrayOf(1, 0, 1)),
                ),
                "kid and alg only" to CoseKey(
                    CoseKeyType.EC2, keyId = byteArrayOf(3), algorithm = CoseAlgorithm.Signature.ESP256, keyParams = null,
                ),
            ),
            nameFn = { it.first },
        ) - { (_, key) ->
            val encoded = coseCompliantSerializer.encodeToByteArray(CoseKeySerializer, key)
            val decoded = coseCompliantSerializer.decodeFromByteArray(CoseKeySerializer, encoded)
            "keeps the key ID" { decoded.keyId shouldBe key.keyId }
            "keeps the algorithm" { decoded.algorithm shouldBeSameInstanceAs key.algorithm }
            "keeps the key type" { decoded.type shouldBeSameInstanceAs key.type }
            "re-encodes to the same bytes" {
                coseCompliantSerializer.encodeToByteArray(CoseKeySerializer, decoded) shouldBe encoded
            }
        }
    }

    "former enums" - {
        "CoseKeyType values are named and enumerated in order" {
            CoseKeyType.entries.map { it.toString() } shouldContainExactly listOf("EC2", "RSA", "SYMMETRIC", "AKP")
            CoseKeyType.entries.map { it.value } shouldContainExactly listOf(2, 3, 4, 7)
        }
        "CoseKeyOperation values are named and enumerated in order" {
            CoseKeyOperation.entries.map { it.identifier } shouldContainExactly (1..10).map { CoseIdentifier.Numeric(it) }
            CoseKeyOperation.entries.first().name shouldBe "SIGN"
        }
        "CoseEllipticCurve values are named and enumerated in order" {
            CoseEllipticCurve.entries.map { it.name } shouldContainExactly listOf("P256", "P384", "P521")
            CoseEllipticCurve.entries.map { it.value } shouldContainExactly listOf(1, 2, 3)
        }
        "deprecated valueOf finds a value by name" {
            @Suppress("DEPRECATION")
            CoseKeyType.valueOf("RSA") shouldBeSameInstanceAs CoseKeyType.RSA
            @Suppress("DEPRECATION")
            CoseEllipticCurve.valueOf("P384") shouldBeSameInstanceAs CoseEllipticCurve.P384
            @Suppress("DEPRECATION")
            CoseKeyOperation.valueOf("MAC_VERIFY") shouldBeSameInstanceAs CoseKeyOperation.MAC_VERIFY
        }
        "deprecated values lists the entries" {
            @Suppress("DEPRECATION")
            CoseKeyType.values().toList() shouldContainExactly CoseKeyType.entries.toList()
        }
    }
}
