package at.asitplus.signum.indispensable

import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.RsaPrivateKey
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import io.kotest.matchers.string.shouldNotContain

private fun String.shouldNotRender(secret: BigInteger) {
    this shouldNotContain secret.toString()
    this shouldNotContain secret.toString(16)
}

/** `toString()` of Signum's private key containers renders no private value. */
val SecretRedactionTest by matrixSuite {

    "RSA private key containers" - {
        data class Case(val name: String, val rendered: () -> String)
        listOf(
            Case("RsaPrivateKey") { RsaTestKey.privateKey().toString() },
            Case("RsaPrivateKey.Parameters") { RsaTestKey.parameters().toString() },
            Case("RsaPrivateKey.PrimeInfo") { RsaPrivateKey.PrimeInfo(RsaTestKey.p, RsaTestKey.dp, RsaTestKey.qi).toString() },
        ).asData(nameFn = { it.name }) test { case ->
            val rendered = case.rendered()
            RsaTestKey.secrets.forEach { rendered.shouldNotRender(it) }
        }
    }

    "EC private keys render no scalar" - {
        BuiltInECCurve.entries.asData(nameFn = { it.name }) test { curve ->
            val scalar = curve.order - BigInteger.TWO
            EcdsaPrivateKey.WithPublicKey(scalar, curve).toString().shouldNotRender(scalar)
        }
    }
}
