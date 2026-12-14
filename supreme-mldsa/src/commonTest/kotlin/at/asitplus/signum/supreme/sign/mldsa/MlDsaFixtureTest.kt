@file:OptIn(at.asitplus.signum.indispensable.SecretExposure::class)

package at.asitplus.signum.supreme.sign.mldsa

import at.asitplus.awesn1.crypto.X509SignatureValue
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaAsn1Provider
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
import at.asitplus.signum.supreme.installSupremeMlDsa
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf

/**
 * Checks Supreme ML-DSA on every target against the fixtures generated on the JVM (see `MlDsaFixtures.kt`), using only
 * in-memory signers and verifiers: the JVM and Android use Bouncy Castle (or the platform's ML-DSA for verification),
 * iOS uses CryptoKit.
 */
val MlDsaFixtureTest by matrixSuite {
    Signum.installSupremeMlDsa()

    data("fixtures", mlDsaFixtures, nameFn = { it.parameterSet.jcaName }) - { fixture ->
        val set = fixture.parameterSet
        val algorithm = MlDsaSignatureAlgorithm[set]
        val publicKey by lazy { PublicKey.fromAsn1(fixture.spki).shouldBeInstanceOf<MlDsaPublicKey>() }

        "public key" - {
            "decodes with the parameter set" { publicKey.parameterSet shouldBe set }
            "re-encodes byte-exactly" { publicKey.asn1.toDer() shouldBe fixture.spki }
            "with NULL parameters decodes to the same key" { PublicKey.fromAsn1(fixture.spkiWithNullParameters) shouldBe publicKey }
            "decodes from did:key to the same key" { PublicKey.fromDid(fixture.didKey) shouldBe publicKey }
            "encodes to the same did:key" { publicKey.didEncoded shouldBe fixture.didKey }
            "has no verifier for the other parameter set" {
                val other = MlDsaParameterSet.entries.first { it != set }
                shouldThrow<UnsupportedCryptoException> { MlDsaSignatureAlgorithm[other].verifierFor(publicKey) }
            }
        }

        val signatures = fixture.signatures.groupBy { it.outcome }
        data("valid signatures", signatures.getValue(MlDsaFixtureOutcome.VALID), nameFn = { it.name }) - { case ->
            "verify" {
                algorithm.verifierFor(publicKey).verify(case.message.bytes, MlDsaSignature(case.signature)) shouldBe
                        SignatureVerifier.Success
            }
            "verify with the key decoded from NULL parameters" {
                algorithm.verifierFor(PublicKey.fromAsn1(fixture.spkiWithNullParameters))
                    .verify(case.message.bytes, MlDsaSignature(case.signature)) shouldBe SignatureVerifier.Success
            }
            "parse" {
                MlDsaAsn1Provider.parseSignature(algorithm, X509SignatureValue(case.signature)) shouldBe MlDsaSignature(case.signature)
            }
        }

        data("invalid signatures", signatures.getValue(MlDsaFixtureOutcome.INVALID), nameFn = { it.name }) - { case ->
            "parse" {
                MlDsaAsn1Provider.parseSignature(algorithm, X509SignatureValue(case.signature)) shouldBe MlDsaSignature(case.signature)
            }
            "fail verification" {
                shouldThrow<InvalidSignature> {
                    algorithm.verifierFor(publicKey).verify(case.message.bytes, MlDsaSignature(case.signature))
                }
            }
        }

        data("malformed signatures", signatures.getValue(MlDsaFixtureOutcome.REJECTED), nameFn = { it.name }) - { case ->
            "are rejected when parsed" {
                shouldThrow<IllegalArgumentException> {
                    MlDsaAsn1Provider.parseSignature(algorithm, X509SignatureValue(case.signature))
                }
            }
            "fail verification" {
                shouldThrow<InvalidSignature> {
                    algorithm.verifierFor(publicKey).verify(case.message.bytes, MlDsaSignature(case.signature))
                }
            }
        }

        "private key" - {
            val decoded by lazy { PrivateKey.fromAsn1(fixture.pkcs8).shouldBeInstanceOf<MlDsaPrivateKey.WithoutPublicKey>() }
            "decodes in the both form" {
                decoded.parameterSet shouldBe set
                decoded.seed.shouldNotBeNull()
                decoded.expandedKey.shouldNotBeNull()
            }
            "re-encodes byte-exactly" { decoded.asn1.toDer() shouldBe fixture.pkcs8 }
            "derives the fixture's public key" { decoded.withPublicKey().publicKey shouldBe publicKey }
            "imports into a signer with the fixture's public key" {
                algorithm.signerFor(decoded.withPublicKey(publicKey)).publicKey shouldBe publicKey
            }
            "is rejected with a foreign public key" {
                val foreign = MlDsaPublicKey(set, publicKey.rawBytes.also { it[0] = (it[0].toInt() xor 1).toByte() })
                shouldThrow<UnsupportedCryptoException> { algorithm.signerFor(decoded.withPublicKey(foreign)) }
            }
            data("signs messages verifiably with the fixture public key", MlDsaFixtureMessage.entries, nameFn = { it.name }) test { message ->
                val signature = algorithm.signerFor(decoded.withPublicKey(publicKey)).sign(message.bytes).signature
                algorithm.verifierFor(publicKey).verify(message.bytes, signature) shouldBe SignatureVerifier.Success
            }
        }
    }
}
