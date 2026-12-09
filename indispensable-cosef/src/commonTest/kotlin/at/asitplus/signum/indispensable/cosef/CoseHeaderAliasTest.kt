package at.asitplus.signum.indispensable.cosef

import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

val CoseHeaderAliasTest by matrixSuite {
    "the deprecated kid returns keyId" {
        val header = object : CoseHeader {
            override val keyId: ByteArray = byteArrayOf(1, 2, 3)
        }
        @Suppress("DEPRECATION")
        header.kid shouldBe header.keyId
    }

    "the deprecated kid is null without a keyId" {
        @Suppress("DEPRECATION")
        object : CoseHeader {}.kid shouldBe null
    }
}
