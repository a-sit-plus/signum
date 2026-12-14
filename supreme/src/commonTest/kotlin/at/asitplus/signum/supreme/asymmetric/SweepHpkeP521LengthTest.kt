package at.asitplus.signum.supreme.asymmetric

import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

/** RFC 9180 Section 7.1: Npk = Nenc = 133 for DHKEM(P-521, HKDF-SHA512), the uncompressed point 0x04 || x || y. */
val SweepHpkeP521LengthTest by matrixSuite {
    "DHKEM(P-521) reports Npk and Nenc of 133 bytes, as RFC 9180 specifies" {
        HPKE.KEM.DHKEM_P521_HKDF_SHA512.Npk.bytes.toInt() shouldBe 133
        HPKE.KEM.DHKEM_P521_HKDF_SHA512.Nenc.bytes.toInt() shouldBe 133
    }
}
