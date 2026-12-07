package at.asitplus.signum.indispensable.josef.mldsa

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.JwsFlattened
import at.asitplus.signum.indispensable.josef.JwsGeneral
import at.asitplus.signum.indispensable.josef.JwsHeaderWrapped
import at.asitplus.signum.indispensable.josef.JwsRaw
import at.asitplus.signum.indispensable.josef.JwsSigner
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.josef.joseBytes
import at.asitplus.signum.indispensable.josef.toJwsAlgorithm
import at.asitplus.signum.indispensable.josef.typed
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupremeMlDsa
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeSameInstanceAs

private val payload = TestPayload("alice")

private suspend fun newSigner(set: MlDsaParameterSet): Signer = Signer.Ephemeral { mlDsa { parameterSet = set } }

private fun Rfc9964JoseExample.parameterSet() = parameterSetCases.single { it.identifier == identifier }

/** ML-DSA JWS with Supreme: the RFC 9964 examples and sign/verify round trips through every JWS serialization. */
val MlDsaJwsSupremeTest by matrixSuite {
    Signum.installSupremeMlDsa()
    Signum.installJosefMlDsa()

    "RFC 9964 Appendix A.1" - {
        data(rfc9964SupportedFigures, nameFn = { it.toString() }) - { example ->
            val case = example.parameterSet()
            val publicKey = MlDsaPublicKey(case.set, example.rawPublicKey)

            "verifies with the raw public key" {
                val signature = JwsRaw.getSignature(example.decodeHeader().algorithm, example.raw.plainSignature)
                MlDsaSignatureAlgorithm[case.set].verifierFor(publicKey)
                    .verify(example.raw.signatureInput, signature) shouldBe SignatureVerifier.Success
            }
            "fails verification with a changed signing input" {
                val signature = JwsRaw.getSignature(example.decodeHeader().algorithm, example.raw.plainSignature)
                shouldThrow<InvalidSignature> {
                    MlDsaSignatureAlgorithm[case.set].verifierFor(publicKey)
                        .verify(example.raw.signatureInput + '.'.code.toByte(), signature)
                }
            }
            "re-encodes its signature to the received bytes" {
                JwsRaw.getSignature(example.decodeHeader().algorithm, example.raw.plainSignature).joseBytes shouldBe
                        example.raw.plainSignature
            }
        }
    }

    "Supreme ML-DSA signers" - {
        data(parameterSetCases, nameFn = { it.identifier }) - { case ->
            "map to the bridge's JWS algorithm" {
                newSigner(case.set).signatureAlgorithm.toJwsAlgorithm() shouldBeSameInstanceAs case.jwsAlgorithm
            }

            "round-trip through compact serialization" {
                val signer = newSigner(case.set)
                val signed = JwsSigner(listOf(signer)).signCompact(TestHeader(case.jwsAlgorithm), payload)
                val decoded = JwsCompact<TestHeader, TestPayload>(signed.toString())
                decoded.header.algorithm shouldBeSameInstanceAs case.jwsAlgorithm
                decoded.payload shouldBe payload
                signer.makeVerifier().verify(decoded.signatureInput, decoded.signature) shouldBe SignatureVerifier.Success
            }

            "round-trip through flattened serialization" {
                val signer = newSigner(case.set)
                val signed = JwsSigner(listOf(signer))
                    .signFlattened(TestHeader(case.jwsAlgorithm, keyId = "key"), payload, setOf("kid"))
                val decoded = joseCompliantSerializer
                    .decodeFromString(JwsFlattened.Raw.serializer(), joseCompliantSerializer.encodeToString(JwsFlattened.Raw.serializer(), signed.raw))
                    .typed<TestHeader, TestPayload>()
                decoded.header shouldBe TestHeader(case.jwsAlgorithm, keyId = "key")
                signer.makeVerifier().verify(decoded.signatureInput, decoded.signature) shouldBe SignatureVerifier.Success
            }
        }

        "round-trip through general serialization with an ML-DSA-65 and an ML-DSA-87 signature" - {
            val sets = parameterSetCases
            data(sets.indices.toList(), nameFn = { "the ${sets[it].identifier} signature verifies" }) test { index ->
                val signers = sets.map { newSigner(it.set) }
                val headers = sets.map { JwsHeaderWrapped(TestHeader(it.jwsAlgorithm, keyId = it.identifier), setOf("kid")) }
                val signed = JwsSigner(signers).signGeneral(payload, headers)
                val decoded = joseCompliantSerializer
                    .decodeFromString(JwsGeneral.Raw.serializer(), joseCompliantSerializer.encodeToString(JwsGeneral.Raw.serializer(), signed.raw))
                    .typed<TestHeader, TestPayload>()
                decoded.headers[index].algorithm shouldBeSameInstanceAs sets[index].jwsAlgorithm
                signers[index].makeVerifier().verify(decoded.signatureInputs[index], decoded.signatures[index]) shouldBe
                        SignatureVerifier.Success
            }
        }
    }
}

