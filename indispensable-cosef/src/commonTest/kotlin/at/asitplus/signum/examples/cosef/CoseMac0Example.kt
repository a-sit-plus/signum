package at.asitplus.signum.examples.cosef

import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.cosef.CborWebToken
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.cosef.CoseMac
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.mac.mac
import at.asitplus.signum.supreme.installSupreme
import de.infix.testBalloon.framework.core.testSuite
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
        val protectedHeader = CoseHeader(
            algorithm = algorithm,
            type = "application/example+cwt",
            /* (2)! */ cwtClaims = CborWebToken(subject = "sensor-42", issuedAt = issuedAt, expiration = issuedAt + 1.hours),
        )
        val reading = SensorReading(sensor = "sensor-42", celsius = 21)

        /* (3)! */ val toBeMaced = CoseMac.prepare(
            protectedHeader = protectedHeader,
            payload = reading,
            payloadSerializer = SensorReading.serializer(),
        )
        /* (4)! */ val tag: ByteArray = algorithm.mac(key, coseCompliantSerializer.encodeToByteArray(toBeMaced))
        /* (5)! */ val mac = CoseMac.create(
            protectedHeader = protectedHeader,
            payload = reading,
            tag = tag,
            payloadSerializer = SensorReading.serializer(),
        )
        /* (6)! */ val bytes: ByteArray = mac.serialize(SensorReading.serializer())
        // --8<-- [end:cose-mac0-create]
        tag.size shouldBe 32
        mac.payload shouldBe reading

        // --8<-- [start:cose-mac0-verify]
        /* (1)! */ val received = CoseMac.deserialize(SensorReading.serializer(), bytes)
        val receivedAlgorithm = received.protectedHeader.algorithm
        /* (2)! */ require(receivedAlgorithm is CoseAlgorithm.MAC) { "Not a COSE MAC algorithm" }
        /* (3)! */ val expected = receivedAlgorithm.mac(key, received.prepareCoseMacInput())
        /* (4)! */ val authentic = expected.contentEquals(received.tag)
        // --8<-- [end:cose-mac0-verify]
        authentic shouldBe true
        received.payload shouldBe reading
        received.protectedHeader.cwtClaims?.subject shouldBe "sensor-42"
        received.serialize(SensorReading.serializer()).contentEquals(bytes) shouldBe true

        // A wrong key, or a different payload under the same tag, does not authenticate.
        receivedAlgorithm.mac(ByteArray(32), received.prepareCoseMacInput()).contentEquals(received.tag) shouldBe false
        val forged = CoseMac.create(
            protectedHeader = protectedHeader,
            payload = reading.copy(celsius = -40),
            tag = tag,
            payloadSerializer = SensorReading.serializer(),
        )
        receivedAlgorithm.mac(key, forged.prepareCoseMacInput()).contentEquals(forged.tag) shouldBe false
    }

    test("the tag is checked over the received protected header bytes") {
        val key = ByteArray(32) { (it * 7).toByte() }
        val reading = SensorReading(sensor = "sensor-42", celsius = 21)
        val payload = CoseMac.create(
            protectedHeader = CoseHeader(algorithm = CoseAlgorithm.MAC.HS256),
            payload = reading, tag = byteArrayOf(0), payloadSerializer = SensorReading.serializer(),
        ).wireFormat.payload!!
        val foreignBytes = foreignOrderedMac0(CoseAlgorithm.MAC.HS256, key, "application/example+cwt", payload)

        val received = CoseMac.deserialize(SensorReading.serializer(), foreignBytes)
        val authentic = CoseAlgorithm.MAC.HS256.mac(key, received.prepareCoseMacInput()).contentEquals(received.tag)
        authentic shouldBe true
        received.payload shouldBe reading
        received.serialize(SensorReading.serializer()).contentEquals(foreignBytes) shouldBe true
        // A re-encoded header would not have produced this tag.
        val signumInput = coseCompliantSerializer.encodeToByteArray(
            CoseMac.prepare(received.protectedHeader, payload = reading, payloadSerializer = SensorReading.serializer())
        )
        CoseAlgorithm.MAC.HS256.mac(key, signumInput).contentEquals(received.tag) shouldBe false
    }
}
