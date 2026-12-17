package at.asitplus.signum.examples.cosef

import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.cosef.COSE
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseContentType
import at.asitplus.signum.indispensable.cosef.CoseMac0
import at.asitplus.signum.indispensable.cosef.CoseMacCreator
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.mac.mac
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import kotlin.time.Duration.Companion.hours
import kotlinx.serialization.encodeToByteArray
import kotlin.time.Instant

private val macKey = ByteArray(32) { (it * 7).toByte() }
private val sensorReading = SensorReading(sensor = "sensor-42", celsius = 21)

/** The COSE_Mac0 of the example, built the same way. */
private suspend fun sensorMac0(): CoseMac0<CwtHeader, SensorReading> {
    val issuedAt = Instant.fromEpochSeconds(1_700_000_000)
    val protectedHeader = CwtHeader(
        algorithm = CoseAlgorithm.MAC.HS256,
        type = CoseContentType.MediaType("application/example+cwt"),
        cwtClaims = SensorClaims(subject = "sensor-42", issuedAt = issuedAt, expiration = issuedAt + 1.hours),
    )
    return CoseMacCreator(CoseAlgorithm.MAC.HS256, macKey).mac0(header = protectedHeader, payload = sensorReading)
}

private suspend fun receivedMac0(): CoseMac0<CwtHeader, SensorReading> =
    CoseMac0<CwtHeader, SensorReading>(sensorMac0().encodeToByteArray())

/** The payload bytes of the reading and a COSE_Mac0 over them whose protected header is not ordered the Signum way. */
private suspend fun foreignMac0(): Pair<ByteArray, ByteArray> {
    val payload = CoseMacCreator(CoseAlgorithm.MAC.HS256, macKey)
        .mac0(header = SigningHeader(CoseAlgorithm.MAC.HS256), payload = sensorReading)
        .raw.plainPayload.shouldNotBeNull()
    return payload to foreignOrderedMac0(CoseAlgorithm.MAC.HS256, macKey, "application/example+cwt", payload)
}

/** E8: a COSE_Mac0 with an HMAC key, the same flow as E7. */
val CoseMac0Example by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installSupreme()

    "A COSE_Mac0 over a sensor reading" - {
        "authenticates after serialization" {
            val key = ByteArray(32) { (it * 7).toByte() }
            val issuedAt = Instant.fromEpochSeconds(1_700_000_000)

            // --8<-- [start:cose-mac0-create]
        /* (1)! */ val algorithm = CoseAlgorithm.MAC.HS256
            val protectedHeader = CwtHeader(
                algorithm = algorithm,
                type = CoseContentType.MediaType("application/example+cwt"),
            /* (2)! */ cwtClaims = SensorClaims(subject = "sensor-42", issuedAt = issuedAt, expiration = issuedAt + 1.hours),
            )
            val reading = SensorReading(sensor = "sensor-42", celsius = 21)

        /* (3)! */ val mac = CoseMacCreator(algorithm, key).mac0(header = protectedHeader, payload = reading)
        /* (4)! */ val bytes: ByteArray = mac.encodeToByteArray()
            // --8<-- [end:cose-mac0-create]

            // --8<-- [start:cose-mac0-verify]
        /* (1)! */ val received = CoseMac0<CwtHeader, SensorReading>(bytes)
            val receivedAlgorithm = received.header.algorithm
        /* (2)! */ require(receivedAlgorithm is CoseAlgorithm.MAC) { "Not a COSE MAC algorithm" }
        /* (3)! */ val expected = receivedAlgorithm.mac(key, received.macInput())
        /* (4)! */ val authentic = expected.contentEquals(received.tag)
            // --8<-- [end:cose-mac0-verify]
            authentic shouldBe true
        }
        "carries a 32-byte tag" {
            sensorMac0().tag.size shouldBe 32
        }
        "carries the reading as payload" {
            sensorMac0().payload shouldBe sensorReading
        }
        "decodes the reading" {
            receivedMac0().payload shouldBe sensorReading
        }
        "decodes the CWT claims" {
            receivedMac0().header.cwtClaims.subject shouldBe "sensor-42"
        }
        "re-encodes to the received bytes" {
            val bytes = sensorMac0().encodeToByteArray()
            val received = CoseMac0<CwtHeader, SensorReading>(bytes)
            received.encodeToByteArray().contentEquals(bytes) shouldBe true
            coseCompliantSerializer.encodeToByteArray(received).contentEquals(bytes) shouldBe true
        }
        "does not authenticate with a wrong key" {
            val received = receivedMac0()
            (received.header.algorithm as CoseAlgorithm.MAC).mac(ByteArray(32), received.macInput()).contentEquals(received.tag) shouldBe false
        }
        "does not authenticate a different payload under the same tag" {
            val received = receivedMac0()
            val otherPayload = coseCompliantSerializer.encodeToByteArray(sensorReading.copy(celsius = -40))
            val forgedInput = COSE.mac0StructureInput(received.raw.plainProtectedHeader, payload = otherPayload)
            (received.header.algorithm as CoseAlgorithm.MAC).mac(macKey, forgedInput).contentEquals(received.tag) shouldBe false
        }
    }

    "A COSE_Mac0 whose protected header is not ordered the Signum way" - {
        "authenticates over the received protected header bytes" {
            val received = CoseMac0<SigningHeader, SensorReading>(foreignMac0().second)
            val authentic = CoseAlgorithm.MAC.HS256.mac(macKey, received.macInput()).contentEquals(received.tag)
            authentic shouldBe true
        }
        "decodes the reading" {
            CoseMac0<SigningHeader, SensorReading>(foreignMac0().second).payload shouldBe sensorReading
        }
        "re-encodes to the received bytes" {
            val foreignBytes = foreignMac0().second
            CoseMac0<SigningHeader, SensorReading>(foreignBytes).encodeToByteArray().contentEquals(foreignBytes) shouldBe true
        }
        "would not have produced its tag with a re-encoded header" {
            val (payload, foreignBytes) = foreignMac0()
            val received = CoseMac0<SigningHeader, SensorReading>(foreignBytes)
            val signumInput = COSE.mac0StructureInput(coseCompliantSerializer.encodeToByteArray(received.header), payload = payload)
            CoseAlgorithm.MAC.HS256.mac(macKey, signumInput).contentEquals(received.tag) shouldBe false
        }
    }
}
