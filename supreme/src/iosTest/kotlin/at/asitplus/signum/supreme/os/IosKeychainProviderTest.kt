@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class, at.asitplus.signum.SignumInternals::class)

package at.asitplus.signum.supreme.os

import at.asitplus.catching
import at.asitplus.signum.ProviderOperationFailed
import at.asitplus.signum.dsl.IosSignerConfiguration
import at.asitplus.signum.dsl.REQUIRED
import at.asitplus.signum.dsl.hardware
import at.asitplus.signum.dsl.signer
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.supreme.azString
import at.asitplus.testballoon.matrix.*
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.encodeToJsonElement
import kotlin.random.Random
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds


val IosKeychainProviderTest by matrixSuite {
    "Authentication timeout readback" - {
        data(
            listOf(null, Duration.ZERO, 10.seconds),
            nameFn = { it?.toString() ?: "no authentication" },
        ) test { authenticationTimeout ->
            val metadata = IosKeyMetadata(
                attestation = null,
                rawUnlockTimeout = authenticationTimeout,
                algSpecific = Json.encodeToJsonElement(IosKeyAlgSpecificMetadata.ECDSA(setOf(Digest.SHA256))),
            ).let { Json.decodeFromString<IosKeyMetadata>(Json.encodeToString(it)) }
            val publicKey = with(EcdsaPublicKey) {
                ECCurve.SECP_256_R_1.generator.asPublicKey()
            }
            val signer = IosSigner.ECDSA(
                alias = "restored-key",
                publicKey = publicKey,
                metadata = metadata,
                config = IosSignerConfiguration(),
            )

            signer.authenticationTimeout shouldBe authenticationTimeout
            signer.needsAuthentication shouldBe (authenticationTimeout != null)
            signer.needsAuthenticationForEveryUse shouldBe (authenticationTimeout == Duration.ZERO)
        }
    }

    "SecKey signer setup failure deletes only the generated key pair" {
        val alias = Random.azString(32)
        try {
            shouldThrow<IllegalStateException> {
                IosKeychainProvider.createSigningKey(alias) {
                    signer { error("signer setup failed after generation") }
                }
            }
            shouldThrow<NoSuchElementException> { IosKeychainProvider.getSignerForKey(alias) }
            IosKeychainProvider.createSigningKey(alias).alias shouldBe alias
        } finally {
            IosKeychainProvider.deleteSigningKey(alias)
        }
    }

    "Creating a key with an alias that already exists" - {

        "fails but leaves the existing key untouched when the new config is broken" {
            val alias = Random.azString(32)
            try {
                // an existing key lives under this alias
                val original = IosKeychainProvider.createSigningKey(alias)

                // attempt to create another key with the same alias, using a config that throws
                val secondAttempt = runCatching { IosKeychainProvider.createSigningKey(alias) {
                    throw IllegalStateException("intentionally broken config")
                }}
                secondAttempt.isFailure shouldBe true

                // the original key must still be present and unchanged
                IosKeychainProvider.getSignerForKey(alias).publicKey shouldBe original.publicKey
            } finally {
                IosKeychainProvider.deleteSigningKey(alias)
            }
        }

        "fails but leaves the existing key untouched when the new config is valid" {
            val alias = Random.azString(32)
            try {
                val original = IosKeychainProvider.createSigningKey(alias)

                val secondAttempt = runCatching { IosKeychainProvider.createSigningKey(alias) }
                secondAttempt.isFailure shouldBe true

                IosKeychainProvider.getSignerForKey(alias).publicKey shouldBe original.publicKey
            } finally {
                IosKeychainProvider.deleteSigningKey(alias)
            }
        }
    }

    "REQUIRED Secure Enclave backing yields an enclave key or fails with ProviderOperationFailed and leaves no alias" {
        val alias = Random.azString(32)
        try {
            val outcome = catching { IosKeychainProvider.createSigningKey(alias) { hardware { backing = REQUIRED } } }
            outcome.exceptionOrNull()?.let { failure ->
                failure.shouldBeInstanceOf<ProviderOperationFailed>()
                shouldThrow<NoSuchElementException> { IosKeychainProvider.getSignerForKey(alias) }
            }
        } finally {
            IosKeychainProvider.deleteSigningKey(alias)
        }
    }
}
