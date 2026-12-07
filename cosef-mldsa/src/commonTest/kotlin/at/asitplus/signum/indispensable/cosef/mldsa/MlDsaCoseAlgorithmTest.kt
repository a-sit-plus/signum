package at.asitplus.signum.indispensable.cosef.mldsa

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.cosef.COSE
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseAlgorithmSerializer
import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.cosef.CoseKey
import at.asitplus.signum.indispensable.cosef.CoseKeyType
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.CoseSignatureAlgorithmProvider
import at.asitplus.signum.indispensable.cosef.CoseSignatureValue
import at.asitplus.signum.indispensable.cosef.coseBytes
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.cosef.toCoseAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm
import at.asitplus.signum.indispensable.sourceFormat
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeSameInstanceAs
import io.kotest.property.Arb
import io.kotest.property.arbitrary.filter
import io.kotest.property.arbitrary.int
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.cbor.CborLabel
import kotlin.random.Random

/** The header parameters of the RFC 9964 examples: `alg` and `kid`. */
@Serializable
internal data class MlDsaHeader(
    @CborLabel(1) override val algorithm: CoseAlgorithm? = null,
    @CborLabel(4) override val kid: ByteArray? = null,
) : CoseHeader

/** A supported ML-DSA COSE algorithm, with its RFC 9964 identifier and its companion-extension getter. */
internal class MlDsaCoseCase(
    val coseValue: Int,
    val parameterSet: MlDsaParameterSet,
    val getter: () -> CoseAlgorithm.Signature,
) {
    val algorithm: CoseAlgorithm.Signature get() = getter()
    val signatureLength: Int get() = parameterSet.signatureLength.bytes.toInt()
    override fun toString() = "${parameterSet.jcaName} ($coseValue)"
}

internal val mlDsaCoseCases = listOf(
    MlDsaCoseCase(-49, MlDsaParameterSet.ML_DSA_65) { CoseAlgorithm.Signature.ML_DSA_65 },
    MlDsaCoseCase(-50, MlDsaParameterSet.ML_DSA_87) { CoseAlgorithm.Signature.ML_DSA_87 },
)

internal fun decodeCoseAlgorithm(identifier: Int): CoseAlgorithm =
    coseCompliantSerializer.decodeFromByteArray(
        CoseAlgorithmSerializer, coseCompliantSerializer.encodeToByteArray(Int.serializer(), identifier)
    )

/** CBOR of the COSE key `{1: 2 (EC2), 3: identifier}`: a key whose only other parameter is `alg`. */
internal fun coseKeyWithAlg(identifier: Int): ByteArray =
    byteArrayOf(0xA2.toByte(), 0x01, 0x02, 0x03) + coseCompliantSerializer.encodeToByteArray(Int.serializer(), identifier)

val MlDsaCoseAlgorithmTest by matrixSuite {
    Signum.installCosefMlDsa()

    data("supported algorithms", mlDsaCoseCases, nameFn = { it.toString() }) - { case ->
        "have the RFC 9964 identifier" {
            case.algorithm.coseValue shouldBe case.coseValue
        }
        "are the provider's stored values" {
            case.algorithm shouldBeSameInstanceAs MlDsaCoseSignatureAlgorithms.knownCoseAlgorithms
                .single { it.coseValue == case.coseValue }
        }
        "bind the parameter set's signature algorithm" {
            case.algorithm.algorithm shouldBe MlDsaSignatureAlgorithm[case.parameterSet]
        }
        "are part of the entries" {
            CoseAlgorithm.Signature.entries.any { it === case.algorithm } shouldBe true
        }
        "decode from their identifier to the stored value" {
            decodeCoseAlgorithm(case.coseValue) shouldBeSameInstanceAs case.algorithm
        }
        "are what the ML-DSA signature algorithm maps to" {
            MlDsaSignatureAlgorithm[case.parameterSet].toCoseAlgorithm() shouldBeSameInstanceAs case.algorithm
        }
        "are claimed by the provider for the ML-DSA signature algorithm" {
            MlDsaCoseSignatureAlgorithms.encodeToCose(MlDsaSignatureAlgorithm[case.parameterSet]) shouldBeSameInstanceAs case.algorithm
        }
        "decode as the alg of a CoseKey" {
            coseCompliantSerializer.decodeFromByteArray(CoseKey.serializer(), coseKeyWithAlg(case.coseValue))
                .algorithm shouldBeSameInstanceAs case.algorithm
        }
        "round trip as the alg of a CoseKey" {
            val key = CoseKey(type = CoseKeyType.EC2, algorithm = case.algorithm, keyParams = null)
            val encoded = coseCompliantSerializer.encodeToByteArray(CoseKey.serializer(), key)
            coseCompliantSerializer.decodeFromByteArray(CoseKey.serializer(), encoded)
                .algorithm shouldBeSameInstanceAs case.algorithm
        }

        "a signature value of the parameter set's length" - {
            val bytes = Random.nextBytes(case.signatureLength)
            val decoded = COSE.getSignature(bytes, MlDsaHeader(case.algorithm))
            "decodes to an MlDsaSignature" {
                decoded shouldBe MlDsaSignature(bytes)
            }
            "retains its CoseSignatureValue when decoded" {
                decoded.sourceFormat shouldBe "CoseSignatureValue"
            }
            "re-encodes byte-identically when decoded" {
                decoded.coseBytes shouldBe bytes
            }
            "encodes to its raw bytes when constructed" {
                MlDsaSignature(bytes).coseBytes shouldBe bytes
            }
        }

        val wrongLengths = Arb.int(0..2 * case.signatureLength).filter { it != case.signatureLength }
        property("a signature value of another length is rejected at decode", wrongLengths, iterations = 32) test { length ->
            shouldThrow<SerializationException> { COSE.getSignature(ByteArray(length), MlDsaHeader(case.algorithm)) }
        }
        property("a signature value of another length is rejected by the provider", wrongLengths, iterations = 32) test { length ->
            shouldThrow<IllegalArgumentException> {
                MlDsaCoseSignatureAlgorithms.parseCoseSignature(case.algorithm.algorithm, CoseSignatureValue(ByteArray(length)))
            }
        }
        property(
            "a signature of a length matching no parameter set is refused when encoding",
            Arb.int(0..2 * case.signatureLength).filter { len -> mlDsaCoseCases.none { it.signatureLength == len } },
            iterations = 32,
        ) test { length ->
            shouldThrow<IllegalArgumentException> {
                MlDsaCoseSignatureAlgorithms.encodeToCose(MlDsaSignature(ByteArray(length)))
            }
        }
        "a signature value of the other parameter set's length is rejected at decode" {
            val other = mlDsaCoseCases.single { it !== case }
            shouldThrow<SerializationException> {
                COSE.getSignature(ByteArray(other.signatureLength), MlDsaHeader(case.algorithm))
            }
        }
    }

    "ML-DSA-44 (-48) is not supported" - {
        "-48 is not part of the entries" {
            CoseAlgorithm.Signature.entries.none { it.coseValue == -48 } shouldBe true
        }
        "-48 does not decode as an algorithm" {
            shouldThrow<SerializationException> { decodeCoseAlgorithm(-48) }
        }
        "RFC 9964 Figure 6 (COSE_Sign1 with -48) is rejected" {
            shouldThrow<SerializationException> { CoseSign1<MlDsaHeader, ByteArray>(rfc9964Figure6MlDsa44.sign1) }
        }
    }

    "the provider" - {
        "lists exactly ML-DSA-65 and ML-DSA-87" {
            MlDsaCoseSignatureAlgorithms.knownCoseAlgorithms.map { it.coseValue } shouldContainExactly listOf(-49, -50)
        }
        "claims no algorithm other than ML-DSA" {
            MlDsaCoseSignatureAlgorithms.encodeToCose(EcdsaAlgorithm.withSHA256).shouldBeNull()
        }
        "declines algorithms other than ML-DSA" {
            MlDsaCoseSignatureAlgorithms.parseCoseSignature(EcdsaAlgorithm.withSHA256, CoseSignatureValue(ByteArray(64)))
                .shouldBeNull()
        }
        "declines signatures other than ML-DSA" {
            MlDsaCoseSignatureAlgorithms.encodeToCose(RsaSignature(Random.nextBytes(256))).shouldBeNull()
        }
        "is registered once however often the bridge is installed" {
            Signum.installCosefMlDsa()
            Signum.installCosefMlDsa()
            ServiceLoader.load<CoseSignatureAlgorithmProvider>().toList()
                .count { it === MlDsaCoseSignatureAlgorithms } shouldBe 1
        }
    }
}
