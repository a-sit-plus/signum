@file:OptIn(at.asitplus.signum.HazardousMaterials::class)

package at.asitplus.signum.indispensable

import at.asitplus.signum.indispensable.kdf.SCrypt
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.indispensable.symmetric.*
import at.asitplus.signum.internals.contentEqualsConstantTime
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.property.Arb
import io.kotest.property.arbitrary.byte
import io.kotest.property.arbitrary.byteArray
import io.kotest.property.arbitrary.int
import io.kotest.property.arbitrary.pair

/** Symmetric parameters and loaded sealed boxes are checked before they reach a platform cipher. */
val SymmetricInputValidationTest by matrixSuite {

    "Loading an authenticated sealed box" - {
        listOf(
            SymmetricEncryptionAlgorithm.AES_128.GCM,
            SymmetricEncryptionAlgorithm.AES_256.GCM,
            SymmetricEncryptionAlgorithm.ChaCha20Poly1305,
            SymmetricEncryptionAlgorithm.AES_128.CBC.HMAC.SHA_256,
        ).asData(nameFn = { it.toString() }) - { algorithm ->
            val nonceBytes = algorithm.nonceSize.bytes.toInt()
            val tagBytes = algorithm.authTagSize.bytes.toInt()
            val data = ByteArray(32)

            "accepts the algorithm's nonce and tag lengths" {
                shouldNotThrowAny { algorithm.sealedBox.withNonce(ByteArray(nonceBytes)).from(data, ByteArray(tagBytes)) }
            }
            "rejects other nonce lengths" - {
                listOf(0, 1, nonceBytes - 1, nonceBytes + 1).asData(nameFn = { "$it bytes" }) test { length ->
                    shouldThrow<IllegalArgumentException> {
                        algorithm.sealedBox.withNonce(ByteArray(length)).from(data, ByteArray(tagBytes))
                    }
                }
            }
            "rejects other tag lengths" - {
                listOf(0, 1, tagBytes - 1, tagBytes + 1).asData(nameFn = { "$it bytes" }) test { length ->
                    shouldThrow<IllegalArgumentException> {
                        algorithm.sealedBox.withNonce(ByteArray(nonceBytes)).from(data, ByteArray(length))
                    }
                }
            }
        }
    }

    "Loading an unauthenticated CBC sealed box rejects IVs other than 16 bytes" - {
        listOf(0, 12, 15, 17).asData(nameFn = { "$it bytes" }) test { length ->
            shouldThrow<IllegalArgumentException> {
                SymmetricEncryptionAlgorithm.AES_128.CBC.PLAIN.sealedBox.withNonce(ByteArray(length)).from(ByteArray(16))
            }
        }
    }

    "CBC-HMAC with a custom tag length rejects a zero-length tag" {
        shouldThrow<IllegalArgumentException> {
            SymmetricEncryptionAlgorithm.AES_128.CBC.HMAC.SHA_256.Custom(0.bit) { ciphertext, iv, aad -> aad + iv + ciphertext }
        }
    }

    "Dedicated MAC keys" - {
        val algorithm = SymmetricEncryptionAlgorithm.AES_128.CBC.HMAC.SHA_256
        val encryptionKey = ByteArray(16)

        "of 128 bits are accepted" {
            shouldNotThrowAny { algorithm.keyFrom(encryptionKey, ByteArray(MIN_MAC_KEY_BYTES)) }
        }
        "shorter than 128 bits are rejected" - {
            listOf(1, 4, MIN_MAC_KEY_BYTES - 1).asData(nameFn = { "$it bytes" }) test { length ->
                shouldThrow<IllegalArgumentException> { algorithm.keyFrom(encryptionKey, ByteArray(length)) }
            }
        }
    }

    "scrypt parameters whose intermediate key length overflows an Int are rejected" - {
        data class Case(val name: String, val create: () -> SCrypt)
        listOf(
            Case("blockSize 2^24 (128·r = 2^31)") { SCrypt(cost = 2, parallelization = 1, blockSize = 1 shl 24) },
            Case("blockSize 2^30 (128·r overflows Int)") { SCrypt(cost = 2, parallelization = 1, blockSize = 1 shl 30) },
            Case("128·r·p beyond 2^31") { SCrypt(cost = 2, parallelization = 1 shl 21, blockSize = 8) },
        ).asData(nameFn = { it.name }) test { case ->
            shouldThrow<IllegalArgumentException> { case.create() }
        }
    }

    property(
        "constant-time comparison agrees with contentEquals",
        Arb.pair(Arb.byteArray(Arb.int(0, 40), Arb.byte()), Arb.byteArray(Arb.int(0, 40), Arb.byte())),
        iterations = 200,
    ) test { (a, b) ->
        a.contentEqualsConstantTime(b) shouldBe a.contentEquals(b)
        a.contentEqualsConstantTime(a.copyOf()) shouldBe true
    }
}
