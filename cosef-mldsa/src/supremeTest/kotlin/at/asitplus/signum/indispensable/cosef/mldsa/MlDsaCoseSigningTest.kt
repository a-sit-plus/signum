package at.asitplus.signum.indispensable.cosef.mldsa

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.cosef.COSE
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseHeaderWrapped
import at.asitplus.signum.indispensable.cosef.CoseSign
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.CoseSigner
import at.asitplus.signum.indispensable.cosef.coseBytes
import at.asitplus.signum.indispensable.cosef.coseKid
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.indispensable.sourceFormat
import at.asitplus.signum.supreme.installSupremeMlDsa
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeSameInstanceAs

private val payload = "hello post quantum signatures".encodeToByteArray()

private suspend fun mlDsaSigner(set: MlDsaParameterSet): Signer = Signer.Ephemeral { mlDsa { parameterSet = set } }

/** [delegate] with a fixed public key that carries [kid] as its `coseKid`. */
private class KeyedSigner(delegate: Signer, kid: ByteArray) : Signer by delegate {
    override val publicKey: PublicKey = delegate.publicKey.also { it.coseKid = kid }
}

private suspend fun verify(algorithm: CoseAlgorithm.Signature, key: PublicKey, input: ByteArray, signature: at.asitplus.signum.indispensable.Signature) =
    algorithm.algorithm.verifierFor(key).verify(input, signature)

val MlDsaCoseSigningTest by matrixSuite {
    Signum.installSupremeMlDsa()
    Signum.installCosefMlDsa()

    data("RFC 9964 Appendix A.2", listOf(rfc9964Figure7MlDsa65, rfc9964Figure8MlDsa87), nameFn = { it.name }) - { example ->
        val received by lazy { CoseSign1<MlDsaHeader, ByteArray>(example.sign1) }
        val algorithm by lazy { received.header.algorithm as CoseAlgorithm.Signature }
        val publicKey by lazy {
            val set = MlDsaParameterSet.entries.single { it.signatureLength.bytes.toInt() == example.rawSignature.size }
            MlDsaPublicKey(set, example.rawPublicKey)
        }

        "decodes alg to the bridge's algorithm" {
            algorithm shouldBeSameInstanceAs mlDsaCoseCases.single { it.coseValue == example.coseValue }.algorithm
        }
        "decodes the raw_signature" {
            received.signature shouldBe MlDsaSignature(example.rawSignature)
        }
        "verifies with the raw_public_key" {
            verify(algorithm, publicKey, received.signatureInput(), received.signature) shouldBe SignatureVerifier.Success
        }
        "re-encodes the signature byte-identically" {
            received.signature.coseBytes shouldBe example.rawSignature
        }
        "fails verification for another payload" {
            val forged = COSE.sign1StructureInput(received.raw.plainProtectedHeader, payload = "forged".encodeToByteArray())
            shouldThrow<InvalidSignature> { verify(algorithm, publicKey, forged, received.signature) }
        }
    }

    data("signing", mlDsaCoseCases, nameFn = { it.toString() }) - { case ->
        "a COSE_Sign1 round trip verifies" {
            val signer = mlDsaSigner(case.parameterSet)
            val bytes = CoseSigner(signer).sign1(MlDsaHeader(case.algorithm), payload).encodeToByteArray()
            val received = CoseSign1<MlDsaHeader, ByteArray>(bytes)
            received.header.algorithm shouldBeSameInstanceAs case.algorithm
            verify(case.algorithm, signer.publicKey, received.signatureInput(), received.signature) shouldBe
                    SignatureVerifier.Success
        }
        "a COSE_Sign round trip verifies" {
            val signer = mlDsaSigner(case.parameterSet)
            val bytes = CoseSigner(signer).sign(
                header = CoseHeaderWrapped(MlDsaHeader()),
                payload = payload,
                signatures = listOf(CoseHeaderWrapped(MlDsaHeader(case.algorithm))),
            ).encodeToByteArray()
            val received = CoseSign<MlDsaHeader, MlDsaHeader, ByteArray>(bytes)
            received.signerHeaders.single().algorithm shouldBeSameInstanceAs case.algorithm
            verify(case.algorithm, signer.publicKey, received.signatureInput(0), received.signatures.single()) shouldBe
                    SignatureVerifier.Success
        }

        "a decoded signature" - {
            "retains its CoseSignatureValue" {
                val signed = CoseSigner(mlDsaSigner(case.parameterSet)).sign1(MlDsaHeader(case.algorithm), payload)
                CoseSign1<MlDsaHeader, ByteArray>(signed.encodeToByteArray()).signature.sourceFormat shouldBe
                        "CoseSignatureValue"
            }
            "re-encodes byte-identically" {
                val signed = CoseSigner(mlDsaSigner(case.parameterSet)).sign1(MlDsaHeader(case.algorithm), payload)
                val received = CoseSign1<MlDsaHeader, ByteArray>(signed.encodeToByteArray())
                received.signature.coseBytes shouldBe received.raw.plainSignature
            }
            "has the parameter set's signature length" {
                val signed = CoseSigner(mlDsaSigner(case.parameterSet)).sign1(MlDsaHeader(case.algorithm), payload)
                signed.raw.plainSignature.size shouldBe case.signatureLength
            }
        }

        "a signer of the other parameter set is not selected" {
            val other = mlDsaCoseCases.single { it !== case }
            shouldThrow<IllegalArgumentException> {
                CoseSigner(mlDsaSigner(other.parameterSet)).sign1(MlDsaHeader(case.algorithm), payload)
            }
        }
        "the signer of the parameter set is selected among signers of both" {
            val other = mlDsaCoseCases.single { it !== case }
            val signer = mlDsaSigner(case.parameterSet)
            val signed = CoseSigner(listOf(mlDsaSigner(other.parameterSet), signer)).sign1(MlDsaHeader(case.algorithm), payload)
            verify(case.algorithm, signer.publicKey, signed.signatureInput(), signed.signature) shouldBe SignatureVerifier.Success
        }
        "the key ID selects among signers of the same parameter set" {
            val first = KeyedSigner(mlDsaSigner(case.parameterSet), byteArrayOf(1))
            val second = KeyedSigner(mlDsaSigner(case.parameterSet), byteArrayOf(2))
            val signed = CoseSigner(listOf(first, second)).sign1(MlDsaHeader(case.algorithm, keyId = byteArrayOf(2)), payload)
            verify(case.algorithm, second.publicKey, signed.signatureInput(), signed.signature) shouldBe SignatureVerifier.Success
        }
        "an unknown key ID selects no signer" {
            val first = KeyedSigner(mlDsaSigner(case.parameterSet), byteArrayOf(1))
            val second = KeyedSigner(mlDsaSigner(case.parameterSet), byteArrayOf(2))
            shouldThrow<IllegalArgumentException> {
                CoseSigner(listOf(first, second)).sign1(MlDsaHeader(case.algorithm, keyId = byteArrayOf(3)), payload)
            }
        }
    }
}
