package at.asitplus.signum.indispensable.josef

import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain

val JsonWebKeyRedactionTest by matrixSuite {
    val k = ByteArray(32) { (it * 7 + 3).toByte() }
    val rendered = JsonWebKey(type = JwkType.SYM, k = k).toString()

    "toString renders no symmetric key bytes" {
        rendered shouldNotContain k.encodeToString(Base64UrlStrict)
        rendered.lowercase() shouldNotContain k.toHexString()
    }
    "toString states the length of the redacted key" {
        rendered shouldContain "32 bytes redacted"
    }
}
