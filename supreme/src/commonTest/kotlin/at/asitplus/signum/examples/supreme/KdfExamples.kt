@file:OptIn(ExperimentalStdlibApi::class)

package at.asitplus.signum.examples.supreme

import at.asitplus.signum.indispensable.kdf.HKDF
import at.asitplus.signum.indispensable.kdf.PBKDF2
import at.asitplus.signum.indispensable.kdf.SCrypt
import at.asitplus.signum.indispensable.kdf.deriveKey
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.indispensable.misc.bytes
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

val KdfExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    "HKDF-SHA256 matches RFC 5869 test case 1" {
        val inputKeyMaterial = ByteArray(22) { 0x0b }
        val salt = "000102030405060708090a0b0c".hexToByteArray()
        val context = "f0f1f2f3f4f5f6f7f8f9".hexToByteArray()
        // --8<-- [start:supreme-kdf-hkdf]
    /* (1)! */ val derivedKey = HKDF.SHA256(info = context)
        /* (2)! */ .deriveKey(salt = salt, ikm = inputKeyMaterial, derivedKeyLength = 42.bytes)
    /* (3)! */ derivedKey.toHexString() shouldBe
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        // --8<-- [end:supreme-kdf-hkdf]
    }

    "PBKDF2-HMAC-SHA256 matches the RFC 7914 test vector" {
        // --8<-- [start:supreme-kdf-pbkdf2]
    /* (1)! */ val derivedKey = PBKDF2.HMAC_SHA256(iterations = 1)
        /* (2)! */ .deriveKey(
                salt = "salt".encodeToByteArray(),
                ikm = "passwd".encodeToByteArray(),
                derivedKeyLength = 512.bit
            )
    /* (3)! */ derivedKey.toHexString() shouldBe
                "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc" +
                "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
        // --8<-- [end:supreme-kdf-pbkdf2]
    }

    "scrypt matches the first RFC 7914 test vector" {
        // --8<-- [start:supreme-kdf-scrypt]
    /* (1)! */ val derivedKey = SCrypt(cost = 16, parallelization = 1, blockSize = 1)
        /* (2)! */ .deriveKey(salt = byteArrayOf(), ikm = byteArrayOf(), derivedKeyLength = 64.bytes)
    /* (3)! */ derivedKey.toHexString() shouldBe
                "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442" +
                "fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
        // --8<-- [end:supreme-kdf-scrypt]
    }
}
