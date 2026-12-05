package at.asitplus.signum.supreme.sign

import at.asitplus.signum.dsl.DSL
import at.asitplus.signum.dsl.SigningKeyConfiguration
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.dsl.PlatformSigningKeyConfigurationBase
import at.asitplus.signum.provider.getTestProvider
import at.asitplus.signum.supreme.os.SigningProviderI
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.property.Arb
import io.kotest.property.arbitrary.int
import kotlin.random.Random

/**
 * RSA key generation rejects public exponents ≤ 3 in the common DSL, so that every target fails the same way before
 * any platform code runs. Decoding and verifying keys with such exponents is unaffected (see [RSAVerifierCommonTests]).
 */
val RsaPublicExponentPolicyTest by matrixSuite {

    property("key configurations with a public exponent of at most 3 are rejected", Arb.int(-16..3), iterations = 20) test { e ->
        shouldThrow<IllegalArgumentException> {
            DSL.resolve(::SigningKeyConfiguration) { rsa { publicExponent = BigInteger(e) } }.rsa.v
        }
    }

    data("key configurations with a larger public exponent are accepted", listOf(5L, 17L, 257L, 65537L), nameFn = { "e=$it" }) test { e ->
        DSL.resolve(::SigningKeyConfiguration) { rsa { publicExponent = BigInteger(e) } }.rsa.v!!.publicExponent shouldBe BigInteger(e)
    }

    "the default public exponent is F4" {
        DSL.resolve(::SigningKeyConfiguration) { rsa { } }.rsa.v!!.publicExponent shouldBe SigningKeyConfiguration.RSAConfiguration.F4
    }

    data("the persistent signing provider rejects them before generating a key", listOf(1, 3), nameFn = { "e=$it" }) test { e ->
        // JKS on the JVM, Android Keystore on Android, the Keychain on iOS: all key configurations share the check.
        @Suppress("UNCHECKED_CAST")
        val provider = getTestProvider() as SigningProviderI<*, *, PlatformSigningKeyConfigurationBase<*>>
        val alias = "signum-rsa-exponent-${Random.nextLong().toULong().toString(16)}"
        shouldThrow<IllegalArgumentException> {
            provider.createSigningKey(alias) { rsa { publicExponent = BigInteger(e) } }
        }
    }
}
