package at.asitplus.signum.examples.cosef

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.cosef.CborWebToken
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.cosef.CoseSigned
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.cosef.toCoseAlgorithm
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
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
        val signer = Signer.Ephemeral { ec {} }
        val publicKey = signer.publicKey
        val certificate = selfSignedCertificateDer(signer)
        val issuedAt = Instant.fromEpochSeconds(1_700_000_000)

        // --8<-- [start:cose-cwt-sign]
        /* (1)! */ val claims = CborWebToken(
            issuer = "https://issuer.example",
            subject = "sensor-42",
            issuedAt = issuedAt,
            expiration = issuedAt + 1.hours,
        )
        val protectedHeader = CoseHeader(
            /* (2)! */ algorithm = signer.signatureAlgorithm.toCoseAlgorithm(),
            type = "application/example+cwt",
            /* (3)! */ cwtClaims = claims,
            /* (4)! */ certificateChain = listOf(certificate),
        )
        val reading = SensorReading(sensor = "sensor-42", celsius = 21)

        /* (5)! */ val toBeSigned = CoseSigned.prepare(
            protectedHeader = protectedHeader,
            payload = reading,
            payloadSerializer = SensorReading.serializer(),
        )
        /* (6)! */ val signature = signer.sign(coseCompliantSerializer.encodeToByteArray(toBeSigned)).signature
        /* (7)! */ val signed = CoseSigned.create(
            protectedHeader = protectedHeader,
            payload = reading,
            signature = signature,
            payloadSerializer = SensorReading.serializer(),
        )
        /* (8)! */ val bytes: ByteArray = signed.serialize(SensorReading.serializer())
        // --8<-- [end:cose-cwt-sign]
        signed.protectedHeader.cwtClaims shouldBe claims
        signed.protectedHeader.certificateChain.shouldNotBeNull().single() shouldBe certificate

        val now = issuedAt + 60.seconds
        // --8<-- [start:cose-cwt-verify]
        /* (1)! */ val received = CoseSigned.deserialize(SensorReading.serializer(), bytes)
        val algorithm = received.protectedHeader.algorithm
        /* (2)! */ require(algorithm is CoseAlgorithm.Signature) { "Not a COSE signature algorithm" }
        /* (3)! */ val verifier = algorithm.algorithm.verifierFor(publicKey)
        /* (4)! */ verifier.verify(received.prepareCoseSignatureInput(), received.signature)

        val receivedClaims = received.protectedHeader.cwtClaims
        val expiration = receivedClaims?.expiration
        /* (5)! */ val stillValid = expiration != null && now < expiration
        /* (6)! */ val chain: List<ByteArray>? = received.protectedHeader.certificateChain
        val receivedReading: SensorReading? = received.payload
        // --8<-- [end:cose-cwt-verify]
        stillValid shouldBe true
        receivedReading shouldBe reading
        receivedClaims?.subject shouldBe "sensor-42"
        chain.shouldNotBeNull().single() shouldBe certificate
        verifier.verify(received.prepareCoseSignatureInput(), received.signature) shouldBe SignatureVerifier.Success
        received.serialize(SensorReading.serializer()).contentEquals(bytes) shouldBe true

        // Changing the claims (protected header) or the payload while keeping the signature is detected.
        val otherClaims = claims.copy(subject = "sensor-43")
        val forgedClaims = CoseSigned.create(
            protectedHeader = protectedHeader.copy(cwtClaims = otherClaims),
            payload = reading,
            signature = signature,
            payloadSerializer = SensorReading.serializer(),
        )
        shouldThrow<InvalidSignature> { verifier.verify(forgedClaims.prepareCoseSignatureInput(), forgedClaims.signature) }
        val forgedPayload = CoseSigned.create(
            protectedHeader = protectedHeader,
            payload = reading.copy(celsius = -40),
            signature = signature,
            payloadSerializer = SensorReading.serializer(),
        )
        shouldThrow<InvalidSignature> { verifier.verify(forgedPayload.prepareCoseSignatureInput(), forgedPayload.signature) }
        // Another key does not verify either.
        val otherVerifier = algorithm.algorithm.verifierFor(Signer.Ephemeral { ec {} }.publicKey)
        shouldThrow<InvalidSignature> { otherVerifier.verify(received.prepareCoseSignatureInput(), received.signature) }
        // Expired once the clock passes `exp`.
        (expiration != null && issuedAt + 2.hours < expiration) shouldBe false
    }

    test("verification uses the received protected header bytes") {
        val signer = Signer.Ephemeral { ec {} }
        val certificate = selfSignedCertificateDer(signer)
        val claims = CborWebToken(subject = "sensor-42", issuedAt = Instant.fromEpochSeconds(1_700_000_000))
        val reading = SensorReading(sensor = "sensor-42", celsius = 21)
        val payload = CoseSigned.create(
            protectedHeader = CoseHeader(algorithm = signer.signatureAlgorithm.toCoseAlgorithm()),
            payload = reading,
            signature = signer.sign(byteArrayOf(1)).signature,
            payloadSerializer = SensorReading.serializer(),
        ).wireFormat.payload.shouldNotBeNull()
        // A foreign sender writes the very same claims and chain, but with the entries in another order.
        val foreignBytes = foreignOrderedSign1(
            signer, "application/example+cwt", payload,
            extras = listOf(CoseHeader(cwtClaims = claims), CoseHeader(certificateChain = listOf(certificate))),
        )

        // --8<-- [start:cose-cwt-foreign]
        /* (1)! */ val received = CoseSigned.deserialize(SensorReading.serializer(), foreignBytes)
        /* (2)! */ val verifier = (received.protectedHeader.algorithm as CoseAlgorithm.Signature)
            .algorithm.verifierFor(signer.publicKey)
        /* (3)! */ verifier.verify(received.prepareCoseSignatureInput(), received.signature)
        /* (4)! */ val forwarded = received.serialize(SensorReading.serializer())
        /* (5)! */ forwarded shouldBe foreignBytes
        // --8<-- [end:cose-cwt-foreign]
        received.payload shouldBe reading
        received.protectedHeader.cwtClaims shouldBe claims
        received.protectedHeader.certificateChain.shouldNotBeNull().single() shouldBe certificate
        // The bytes a re-encoding of the parsed header would produce are not the ones that were signed ...
        val reEncoded = coseCompliantSerializer.encodeToByteArray(received.protectedHeader)
        reEncoded.contentEquals(received.wireFormat.rawProtectedHeader) shouldBe false
        val signumInput = coseCompliantSerializer.encodeToByteArray(
            CoseSigned.prepare(received.protectedHeader, payload = reading, payloadSerializer = SensorReading.serializer())
        )
        shouldThrow<InvalidSignature> { verifier.verify(signumInput, received.signature) }
        // ... and the received bytes are forwarded unchanged.
        forwarded.contentEquals(foreignBytes) shouldBe true
    }
}
