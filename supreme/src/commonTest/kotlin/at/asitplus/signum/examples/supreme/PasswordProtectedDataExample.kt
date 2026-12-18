package at.asitplus.signum.examples.supreme

import at.asitplus.awesn1.encoding.encodeTo4Bytes
import at.asitplus.signum.indispensable.kdf.PBKDF2
import at.asitplus.signum.indispensable.kdf.deriveKey
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.symmetric.authTag
import at.asitplus.signum.indispensable.symmetric.from
import at.asitplus.signum.indispensable.symmetric.keyFrom
import at.asitplus.signum.indispensable.symmetric.nonce
import at.asitplus.signum.indispensable.symmetric.sealedBox
import at.asitplus.signum.supreme.symmetric.decrypt
import at.asitplus.signum.supreme.symmetric.encrypt
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import org.kotlincrypto.random.CryptoRand

// --8<-- [start:supreme-e9-container]
    // Container: version (1 byte) | iterations (4 bytes) | salt (16 bytes) | nonce (12) | ciphertext | tag (16)
    // The first three fields form the header. It is bound to the ciphertext as associated data.
/* (1)! */ private val AES_256_GCM = SymmetricEncryptionAlgorithm.AES_256.GCM
/* (2)! */ private const val FORMAT_VERSION: Byte = 1
/* (3)! */ private const val SALT_BYTES = 16 // SP 800-132, 5.1: at least 128 random bits
/* (4)! */ private const val HEADER_BYTES = 1 + 4 + SALT_BYTES
/* (5)! */ private const val NONCE_BYTES = 12 // SP 800-38D, 5.2.1.1: 96 bits are recommended
/* (6)! */ private const val TAG_BYTES = 16 // SP 800-38D, 5.2.1.2: 128 bits
/* (7)! */ private const val MIN_ITERATIONS = 1_000 // SP 800-132, 5.2: the (outdated) minimum
/* (8)! */ private const val MAX_ITERATIONS = 10_000_000 // SP 800-132, 5.2 names it for critical keys; as a limit, it bounds the work an attacker can force
/* (9)! */ private const val ITERATIONS = 1_000
// --8<-- [end:supreme-e9-container]

// --8<-- [start:supreme-e9-protect]
/* (1)! */ suspend fun protect(password: String, plaintext: ByteArray, iterations: Int = ITERATIONS): ByteArray {
    /* (2)! */ require(iterations in MIN_ITERATIONS..MAX_ITERATIONS)
        // a fresh random salt for every message also yields a fresh key for every message
    /* (3)! */ val salt = CryptoRand.Default.nextBytes(ByteArray(SALT_BYTES))
    /* (4)! */ val header = byteArrayOf(FORMAT_VERSION) + iterations.encodeTo4Bytes() + salt

    /* (5)! */ val key = AES_256_GCM.keyFrom(
        /* (6)! */ PBKDF2.HMAC_SHA256(iterations).deriveKey(salt, password.encodeToByteArray(), AES_256_GCM.keySize)
        )
    /* (7)! */ val box = key.encrypt(plaintext, authenticatedData = header)
    /* (8)! */ return header + box.nonce + box.encryptedData + box.authTag
    }
// --8<-- [end:supreme-e9-protect]

// --8<-- [start:supreme-e9-unprotect]
suspend fun unprotect(password: String, container: ByteArray): ByteArray {
/* (1)! */ require(container.size >= HEADER_BYTES + NONCE_BYTES + TAG_BYTES) { "Container too short" }
/* (2)! */ require(container[0] == FORMAT_VERSION) { "Unknown container version" }
/* (3)! */ val header = container.copyOfRange(0, HEADER_BYTES)
/* (4)! */ val iterations = container.copyOfRange(1, 5).fold(0) { acc, byte -> (acc shl 8) or (byte.toInt() and 0xff) }
/* (5)! */ require(iterations in MIN_ITERATIONS..MAX_ITERATIONS) { "Iteration count out of range" }
/* (6)! */ val salt = header.copyOfRange(5, HEADER_BYTES)
    val nonce = container.copyOfRange(HEADER_BYTES, HEADER_BYTES + NONCE_BYTES)
    val ciphertext = container.copyOfRange(HEADER_BYTES + NONCE_BYTES, container.size - TAG_BYTES)
    val tag = container.copyOfRange(container.size - TAG_BYTES, container.size)

/* (7)! */ val key = AES_256_GCM.keyFrom(
        PBKDF2.HMAC_SHA256(iterations).deriveKey(salt, password.encodeToByteArray(), AES_256_GCM.keySize)
    )
/* (8)! */ val box = AES_256_GCM.sealedBox.withNonce(nonce).from(ciphertext, tag)
    // fails if the password is wrong or if the header or the ciphertext were modified
/* (9)! */ return box.decrypt(key, authenticatedData = header)
}
// --8<-- [end:supreme-e9-unprotect]

/** A named change to a container, applied to a copy. */
private class Tampering(val description: String, val change: (ByteArray) -> ByteArray)

/** Flips the lowest bit of the byte at [index] (computed from the container) in a copy of the container. */
private fun flipAt(description: String, index: (ByteArray) -> Int) = Tampering(description) { container ->
    container.copyOf().also { val i = index(it); it[i] = (it[i].toInt() xor 1).toByte() }
}

private val authenticatedFieldTamperings = listOf(
    flipAt("the salt") { 5 },
    // 1,000 -> 1,001
    flipAt("the iteration count") { 4 },
    flipAt("the ciphertext") { HEADER_BYTES + NONCE_BYTES },
    flipAt("the tag") { it.size - 1 },
)

private val implausibleParameters = listOf(
    Tampering("an unknown format version") { it.copyOf().also { c -> c[0] = 2 } },
    Tampering("an iteration count above the maximum") { it.copyOf().also { c -> c[1] = 0x7f } },
    Tampering("a truncated container") { it.copyOf(10) },
)

val PasswordProtectedDataExample by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    val secret = "Dear diary, today I learned about PBKDF2.".encodeToByteArray()

    "A password-protected container" - {
        "opens with the right password" {
            // --8<-- [start:supreme-e9-usage]
        /* (1)! */ val container = protect("correct horse battery staple", secret)
        /* (2)! */ val recovered = unprotect("correct horse battery staple", container)
        /* (3)! */ recovered shouldBe secret
            // --8<-- [end:supreme-e9-usage]
        }
        "holds header, nonce, ciphertext and tag" {
            protect("correct horse battery staple", secret).size shouldBe
                HEADER_BYTES + NONCE_BYTES + secret.size + TAG_BYTES
        }
        "starts with the format version" {
            protect("correct horse battery staple", secret)[0] shouldBe FORMAT_VERSION
        }
        "gets a fresh salt for every message" {
            val first = protect("pw", secret)
            val second = protect("pw", secret)
            first.copyOfRange(5, HEADER_BYTES) shouldNotBe second.copyOfRange(5, HEADER_BYTES)
        }
        "differs for every message of the same plaintext and password" {
            protect("pw", secret) shouldNotBe protect("pw", secret)
        }
        "does not open with a wrong password" {
            val container = protect("correct horse battery staple", secret)
            shouldThrowAny { unprotect("correct horse battery stapl3", container) }
        }
        "does not open after a bit flip in" - {
            data(authenticatedFieldTamperings, nameFn = { it.description }) test { tampering ->
                val container = protect("pw", secret, iterations = 1_000)
                shouldThrowAny { unprotect("pw", tampering.change(container)) }
            }
        }
        "is rejected before any key derivation for" - {
            data(implausibleParameters, nameFn = { it.description }) test { tampering ->
                val container = protect("pw", secret)
                shouldThrowAny { unprotect("pw", tampering.change(container)) }
            }
        }
    }
}
