package at.asitplus.signum.examples.cosef

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.cosef.COSE
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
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
import de.infix.testBalloon.framework.core.testSuite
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

/** E7: a COSE_Sign1 that carries CWT claims and an `x5chain` in its protected header. */
val CwtSign1Example by testSuite {
    Signum.installSupreme()

    test("sign, serialize and verify a COSE_Sign1 with CWT claims and x5chain") {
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
            type = "application/example+cwt",
        /* (3)! */ cwtClaims = claims,
        /* (4)! */ certificateChain = listOf(certificate),
        )
        val reading = SensorReading(sensor = "sensor-42", celsius = 21)

    /* (5)! */ val signed = CoseSigner(signer).sign1(header = protectedHeader, payload = reading)
    /* (6)! */ val bytes: ByteArray = signed.encodeToByteArray()
        // --8<-- [end:cose-cwt-sign]
        signed.header.cwtClaims shouldBe claims
        signed.header.certificateChain.shouldNotBeNull().single() shouldBe certificate

        val now = issuedAt + 60.seconds
        // --8<-- [start:cose-cwt-verify]
    /* (1)! */ val received = CoseSign1<CwtHeader, SensorReading>(bytes)
        val algorithm = received.header.algorithm
    /* (2)! */ require(algorithm is CoseAlgorithm.Signature) { "Not a COSE signature algorithm" }
    /* (3)! */ val verifier = algorithm.algorithm.verifierFor(publicKey)
    /* (4)! */ verifier.verify(received.signatureInput(), received.signature)

        val receivedClaims = received.header.cwtClaims
        val expiration = receivedClaims.expiration
    /* (5)! */ val stillValid = expiration != null && now < expiration
    /* (6)! */ val chain: List<ByteArray>? = received.header.certificateChain
        val receivedReading: SensorReading? = received.payload
        // --8<-- [end:cose-cwt-verify]
        stillValid shouldBe true
        receivedReading shouldBe reading
        receivedClaims.subject shouldBe "sensor-42"
        chain.shouldNotBeNull().single() shouldBe certificate
        verifier.verify(received.signatureInput(), received.signature) shouldBe SignatureVerifier.Success
        received.encodeToByteArray().contentEquals(bytes) shouldBe true
        coseCompliantSerializer.encodeToByteArray(received).contentEquals(bytes) shouldBe true

        // Changing the claims (protected header) or the payload while keeping the signature is detected.
        val payloadBytes = received.raw.plainPayload.shouldNotBeNull()
        val otherHeader = coseCompliantSerializer.encodeToByteArray(
            protectedHeader.copy(cwtClaims = claims.copy(subject = "sensor-43"))
        )
        shouldThrow<InvalidSignature> {
            verifier.verify(COSE.sign1StructureInput(otherHeader, payload = payloadBytes), received.signature)
        }
        val otherPayload = coseCompliantSerializer.encodeToByteArray(reading.copy(celsius = -40))
        shouldThrow<InvalidSignature> {
            verifier.verify(COSE.sign1StructureInput(received.raw.plainProtectedHeader, payload = otherPayload), received.signature)
        }
        // Another key does not verify either.
        val otherVerifier = algorithm.algorithm.verifierFor(Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }.publicKey)
        shouldThrow<InvalidSignature> { otherVerifier.verify(received.signatureInput(), received.signature) }
        // Expired once the clock passes `exp`.
        (expiration != null && issuedAt + 2.hours < expiration) shouldBe false
    }

    test("verification uses the received protected header bytes") {
        val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
        val certificate = selfSignedCertificateDer(signer)
        val claims = SensorClaims(subject = "sensor-42", issuedAt = Instant.fromEpochSeconds(1_700_000_000))
        val reading = SensorReading(sensor = "sensor-42", celsius = 21)
        val payload = CoseSigner(signer)
            .sign1(header = SigningHeader(signer.signatureAlgorithm.toCoseAlgorithm()), payload = reading)
            .raw.plainPayload.shouldNotBeNull()
        // A foreign sender writes the very same claims and chain, but with the entries in another order.
        val foreignBytes = foreignOrderedSign1(
            signer, "application/example+cwt", payload,
            extras = listOf(cwtClaimsEntry(claims), certificateChainEntry(listOf(certificate))),
        )

        // --8<-- [start:cose-cwt-foreign]
    /* (1)! */ val received = CoseSign1<CwtHeader, SensorReading>(foreignBytes)
    /* (2)! */ val verifier = (received.header.algorithm as CoseAlgorithm.Signature)
            .algorithm.verifierFor(signer.publicKey)
    /* (3)! */ verifier.verify(received.signatureInput(), received.signature)
    /* (4)! */ val forwarded = received.encodeToByteArray()
    /* (5)! */ forwarded shouldBe foreignBytes
        // --8<-- [end:cose-cwt-foreign]
        received.payload shouldBe reading
        received.header.cwtClaims shouldBe claims
        received.header.certificateChain.shouldNotBeNull().single() shouldBe certificate
        // The bytes a re-encoding of the parsed header would produce are not the ones that were signed ...
        val reEncoded = coseCompliantSerializer.encodeToByteArray(received.header)
        reEncoded.contentEquals(received.raw.plainProtectedHeader) shouldBe false
        shouldThrow<InvalidSignature> {
            verifier.verify(COSE.sign1StructureInput(reEncoded, payload = payload), received.signature)
        }
        // ... and the received bytes are forwarded unchanged.
        forwarded.contentEquals(foreignBytes) shouldBe true
    }
}
