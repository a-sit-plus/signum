package at.asitplus.signum.indispensable.cosef

import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain

val CoseKeyRedactionTest by matrixSuite {
    val k = ByteArray(32) { (it * 7 + 3).toByte() }
    val rendered = CoseKey(type = CoseKeyType.SYMMETRIC, keyParams = CoseKeyParams.SymmKeyParams(k)).toString()

    "toString renders no symmetric key bytes" {
        rendered.lowercase() shouldNotContain k.toHexString()
        rendered shouldNotContain k.encodeToString(Base64UrlStrict)
    }
    "toString states the length of the redacted key" {
        rendered shouldContain "32 bytes redacted"
    }
}
