package at.asitplus.signum.examples.cosef

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.cosef.COSE
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseContentType
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.CoseSigner
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.cosef.toCoseAlgorithm
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToByteArray
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

// --8<-- [start:cose-cwt-payload]
@Serializable
data class SensorReading(val sensor: String, val celsius: Int)
// --8<-- [end:cose-cwt-payload]

private val cwtIssuedAt = Instant.fromEpochSeconds(1_700_000_000)
private val cwtReading = SensorReading(sensor = "sensor-42", celsius = 21)

/** The signed CWT of the example, built the same way, with everything a check needs. */
private class SignedCwt(
    val signer: Signer,
    val certificate: ByteArray,
    val claims: SensorClaims,
    val protectedHeader: CwtHeader,
    val signed: CoseSign1<CwtHeader, SensorReading>,
) {
    val bytes: ByteArray get() = signed.encodeToByteArray()
    val received: CoseSign1<CwtHeader, SensorReading> get() = CoseSign1<CwtHeader, SensorReading>(bytes)
    suspend fun verifier(): SignatureVerifier =
        (received.header.algorithm as CoseAlgorithm.Signature).algorithm.verifierFor(signer.publicKey)
}

private suspend fun signedCwt(): SignedCwt {
    val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
    val certificate = selfSignedCertificateDer(signer)
    val claims = SensorClaims(
        issuer = "https://issuer.example",
        subject = "sensor-42",
        issuedAt = cwtIssuedAt,
        expiration = cwtIssuedAt + 1.hours,
    )
    val protectedHeader = CwtHeader(
        algorithm = signer.signatureAlgorithm.toCoseAlgorithm(),
        type = CoseContentType.MediaType("application/example+cwt"),
        cwtClaims = claims,
        certificateChain = listOf(certificate),
    )
    return SignedCwt(signer, certificate, claims, protectedHeader, CoseSigner(signer).sign1(header = protectedHeader, payload = cwtReading))
}

/** A COSE_Sign1 that carries the claims and chain of the example in a protected header not ordered the Signum way. */
private class ForeignCwt(val signer: Signer, val certificate: ByteArray, val claims: SensorClaims, val payload: ByteArray, val foreignBytes: ByteArray) {
    val received: CoseSign1<CwtHeader, SensorReading> get() = CoseSign1<CwtHeader, SensorReading>(foreignBytes)
}

private suspend fun foreignCwt(): ForeignCwt {
    val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
    val certificate = selfSignedCertificateDer(signer)
    val claims = SensorClaims(subject = "sensor-42", issuedAt = Instant.fromEpochSeconds(1_700_000_000))
    val payload = CoseSigner(signer)
        .sign1(header = SigningHeader(signer.signatureAlgorithm.toCoseAlgorithm()), payload = cwtReading)
        .raw.plainPayload.shouldNotBeNull()
    // A foreign sender writes the very same claims and chain, but with the entries in another order.
    val foreignBytes = foreignOrderedSign1(
        signer, "application/example+cwt", payload,
        extras = listOf(cwtClaimsEntry(claims), certificateChainEntry(listOf(certificate))),
    )
    return ForeignCwt(signer, certificate, claims, payload, foreignBytes)
}

/** E7: a COSE_Sign1 that carries CWT claims and an `x5chain` in its protected header. */
val CwtSign1Example by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installSupreme()

    "A COSE_Sign1 with CWT claims and x5chain" - {
        "verifies and yields claims that are still valid, its chain and its reading" {
            val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
            val publicKey = signer.publicKey
            val certificate = selfSignedCertificateDer(signer)
            val issuedAt = Instant.fromEpochSeconds(1_700_000_000)

            // --8<-- [start:cose-cwt-sign]
        /* (1)! */ val claims = SensorClaims(
                issuer = "https://issuer.example",
                subject = "sensor-42",
                issuedAt = issuedAt,
                expiration = issuedAt + 1.hours,
            )
            val protectedHeader = CwtHeader(
            /* (2)! */ algorithm = signer.signatureAlgorithm.toCoseAlgorithm(),
                type = CoseContentType.MediaType("application/example+cwt"),
            /* (3)! */ cwtClaims = claims,
            /* (4)! */ certificateChain = listOf(certificate),
            )
            val reading = SensorReading(sensor = "sensor-42", celsius = 21)

        /* (5)! */ val signed = CoseSigner(signer).sign1(header = protectedHeader, payload = reading)
        /* (6)! */ val bytes: ByteArray = signed.encodeToByteArray()
            // --8<-- [end:cose-cwt-sign]

            val now = issuedAt + 60.seconds
            // --8<-- [start:cose-cwt-verify]
        /* (1)! */ val received = CoseSign1<CwtHeader, SensorReading>(bytes)
        /* (2)! */ require(received.header.algorithm == CoseAlgorithm.Signature.ESP384) { "Unexpected algorithm" }
        /* (3)! */ val verifier = CoseAlgorithm.Signature.ESP384.algorithm.verifierFor(publicKey)
        /* (4)! */ verifier.verify(received.signatureInput(), received.signature)

            val receivedClaims = received.header.cwtClaims
            val expiration = receivedClaims.expiration
        /* (5)! */ val stillValid = expiration != null && now < expiration
        /* (6)! */ val chain: List<ByteArray>? = received.header.certificateChain
            val receivedReading: SensorReading? = received.payload
            // --8<-- [end:cose-cwt-verify]
            stillValid shouldBe true
            receivedReading shouldBe reading
            chain.shouldNotBeNull().single() shouldBe certificate
        }
        "carries the claims in its protected header" {
            val cwt = signedCwt()
            cwt.signed.header.cwtClaims shouldBe cwt.claims
        }
        "carries the certificate chain in its protected header" {
            val cwt = signedCwt()
            cwt.signed.header.certificateChain.shouldNotBeNull().single() shouldBe cwt.certificate
        }
        "decodes the claims" {
            signedCwt().received.header.cwtClaims.subject shouldBe "sensor-42"
        }
        "verifies with the signer's key" {
            val cwt = signedCwt()
            val received = cwt.received
            cwt.verifier().verify(received.signatureInput(), received.signature) shouldBe SignatureVerifier.Success
        }
        "re-encodes to the received bytes" {
            val cwt = signedCwt()
            val bytes = cwt.bytes
            val received = CoseSign1<CwtHeader, SensorReading>(bytes)
            received.encodeToByteArray().contentEquals(bytes) shouldBe true
            coseCompliantSerializer.encodeToByteArray(received).contentEquals(bytes) shouldBe true
        }
        "fails verification" - {
            "with changed claims" {
                val cwt = signedCwt()
                val received = cwt.received
                val otherHeader = coseCompliantSerializer.encodeToByteArray(
                    cwt.protectedHeader.copy(cwtClaims = cwt.claims.copy(subject = "sensor-43"))
                )
                shouldThrow<InvalidSignature> {
                    cwt.verifier().verify(
                        COSE.sign1StructureInput(otherHeader, payload = received.raw.plainPayload.shouldNotBeNull()),
                        received.signature,
                    )
                }
            }
            "with a changed payload" {
                val cwt = signedCwt()
                val received = cwt.received
                val otherPayload = coseCompliantSerializer.encodeToByteArray(cwtReading.copy(celsius = -40))
                shouldThrow<InvalidSignature> {
                    cwt.verifier().verify(COSE.sign1StructureInput(received.raw.plainProtectedHeader, payload = otherPayload), received.signature)
                }
            }
            "with another key" {
                val received = signedCwt().received
                val algorithm = received.header.algorithm as CoseAlgorithm.Signature
                val otherVerifier = algorithm.algorithm.verifierFor(Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }.publicKey)
                shouldThrow<InvalidSignature> { otherVerifier.verify(received.signatureInput(), received.signature) }
            }
        }
        "has expired once the clock passes exp" {
            val expiration = signedCwt().received.header.cwtClaims.expiration
            (expiration != null && cwtIssuedAt + 2.hours < expiration) shouldBe false
        }
    }

    "A COSE_Sign1 with CWT claims whose protected header is not ordered the Signum way" - {
        "verifies over the received bytes and forwards them unchanged" {
            val fixture = foreignCwt()
            val signer = fixture.signer
            val foreignBytes = fixture.foreignBytes

            // --8<-- [start:cose-cwt-foreign]
        /* (1)! */ val received = CoseSign1<CwtHeader, SensorReading>(foreignBytes)
            require(received.header.algorithm == CoseAlgorithm.Signature.ESP384) { "Unexpected algorithm" }
        /* (2)! */ val verifier = CoseAlgorithm.Signature.ESP384.algorithm.verifierFor(signer.publicKey)
        /* (3)! */ verifier.verify(received.signatureInput(), received.signature)
        /* (4)! */ val forwarded = received.encodeToByteArray()
        /* (5)! */ forwarded shouldBe foreignBytes
            // --8<-- [end:cose-cwt-foreign]
            forwarded.contentEquals(foreignBytes) shouldBe true
        }
        "decodes the reading" {
            foreignCwt().received.payload shouldBe cwtReading
        }
        "decodes the claims" {
            val fixture = foreignCwt()
            fixture.received.header.cwtClaims shouldBe fixture.claims
        }
        "decodes the certificate chain" {
            val fixture = foreignCwt()
            fixture.received.header.certificateChain.shouldNotBeNull().single() shouldBe fixture.certificate
        }
        "was not signed over a re-encoding of its parsed header" {
            val fixture = foreignCwt()
            val received = fixture.received
            val reEncoded = coseCompliantSerializer.encodeToByteArray(received.header)
            reEncoded.contentEquals(received.raw.plainProtectedHeader) shouldBe false
        }
        "does not verify over a re-encoding of its parsed header" {
            val fixture = foreignCwt()
            val received = fixture.received
            val verifier = (received.header.algorithm as CoseAlgorithm.Signature).algorithm.verifierFor(fixture.signer.publicKey)
            val reEncoded = coseCompliantSerializer.encodeToByteArray(received.header)
            shouldThrow<InvalidSignature> {
                verifier.verify(COSE.sign1StructureInput(reEncoded, payload = fixture.payload), received.signature)
            }
        }
    }
}
