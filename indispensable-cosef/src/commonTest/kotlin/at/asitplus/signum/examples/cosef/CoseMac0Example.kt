package at.asitplus.signum.examples.cosef

import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.cosef.COSE
import at.asitplus.signum.indispensable.cosef.CborWebToken
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseMac0
import at.asitplus.signum.indispensable.cosef.CoseMacCreator
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.mac.mac
import at.asitplus.signum.supreme.installSupreme
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import kotlin.time.Duration.Companion.hours
import kotlinx.serialization.encodeToByteArray
import kotlin.time.Instant

/** E8: a COSE_Mac0 with an HMAC key, the same flow as E7. */
val CoseMac0Example by testSuite {
    Signum.installSupreme()

    test("create, serialize and verify a COSE_Mac0") {
        val key = ByteArray(32) { (it * 7).toByte() }
        val issuedAt = Instant.fromEpochSeconds(1_700_000_000)

        // --8<-- [start:cose-mac0-create]
        /* (1)! */ val algorithm = CoseAlgorithm.MAC.HS256
        val protectedHeader = CwtHeader(
            algorithm = algorithm,
            type = "application/example+cwt",
            /* (2)! */ cwtClaims = CborWebToken(subject = "sensor-42", issuedAt = issuedAt, expiration = issuedAt + 1.hours),
        )
        val reading = SensorReading(sensor = "sensor-42", celsius = 21)

        /* (3)! */ val mac = CoseMacCreator(algorithm, key).mac0(header = protectedHeader, payload = reading)
        /* (4)! */ val bytes: ByteArray = mac.encodeToByteArray()
        // --8<-- [end:cose-mac0-create]
        mac.tag.size shouldBe 32
        mac.payload shouldBe reading

        // --8<-- [start:cose-mac0-verify]
        /* (1)! */ val received = CoseMac0<CwtHeader, SensorReading>(bytes)
        val receivedAlgorithm = received.header.algorithm
        /* (2)! */ require(receivedAlgorithm is CoseAlgorithm.MAC) { "Not a COSE MAC algorithm" }
        /* (3)! */ val expected = receivedAlgorithm.mac(key, received.macInput())
        /* (4)! */ val authentic = expected.contentEquals(received.tag)
        // --8<-- [end:cose-mac0-verify]
        authentic shouldBe true
        received.payload shouldBe reading
        received.header.cwtClaims.subject shouldBe "sensor-42"
        received.encodeToByteArray().contentEquals(bytes) shouldBe true
        coseCompliantSerializer.encodeToByteArray(received).contentEquals(bytes) shouldBe true

        // A wrong key, or a different payload under the same tag, does not authenticate.
        receivedAlgorithm.mac(ByteArray(32), received.macInput()).contentEquals(received.tag) shouldBe false
        val otherPayload = coseCompliantSerializer.encodeToByteArray(reading.copy(celsius = -40))
        val forgedInput = COSE.mac0StructureInput(received.raw.plainProtectedHeader, payload = otherPayload)
        receivedAlgorithm.mac(key, forgedInput).contentEquals(received.tag) shouldBe false
    }

    test("the tag is checked over the received protected header bytes") {
        val key = ByteArray(32) { (it * 7).toByte() }
        val reading = SensorReading(sensor = "sensor-42", celsius = 21)
        val payload = CoseMacCreator(CoseAlgorithm.MAC.HS256, key)
            .mac0(header = SigningHeader(CoseAlgorithm.MAC.HS256), payload = reading)
            .raw.plainPayload.shouldNotBeNull()
        val foreignBytes = foreignOrderedMac0(CoseAlgorithm.MAC.HS256, key, "application/example+cwt", payload)

        val received = CoseMac0<SigningHeader, SensorReading>(foreignBytes)
        val authentic = CoseAlgorithm.MAC.HS256.mac(key, received.macInput()).contentEquals(received.tag)
        authentic shouldBe true
        received.payload shouldBe reading
        received.encodeToByteArray().contentEquals(foreignBytes) shouldBe true
        // A re-encoded header would not have produced this tag.
        val signumInput = COSE.mac0StructureInput(coseCompliantSerializer.encodeToByteArray(received.header), payload = payload)
        CoseAlgorithm.MAC.HS256.mac(key, signumInput).contentEquals(received.tag) shouldBe false
    }
}
