@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class, at.asitplus.signum.SignumInternals::class)

package at.asitplus.signum.supreme.os

import at.asitplus.signum.dsl.IosSignerConfiguration
import at.asitplus.signum.dsl.IosSignerSigningConfiguration
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureInput
import at.asitplus.signum.indispensable.sign.SignatureResult
import at.asitplus.signum.indispensable.sign.UnlockFailed
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.parseSecKeySignature
import at.asitplus.signum.supreme.CFCryptoOperationFailed
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.withContext
import at.asitplus.signum.dsl.IosSecureEnclaveConfiguration
import at.asitplus.signum.dsl.DISCOURAGED
import at.asitplus.signum.dsl.IosSigningKeyConfiguration
import at.asitplus.signum.dsl.REQUIRED
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.hardware
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.internals.cfDictionaryOf
import at.asitplus.signum.internals.getAndTake
import at.asitplus.signum.internals.toKotlinString
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.value
import platform.CoreFoundation.CFDictionaryRefVar
import platform.CoreFoundation.CFRelease
import platform.CoreFoundation.CFStringRef
import platform.Foundation.NSProcessInfo
import platform.Security.*
import at.asitplus.signum.dsl.signer
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.supreme.azString
import at.asitplus.signum.supreme.sign.SignerTarget
import at.asitplus.signum.supreme.sign.TestSuites
import at.asitplus.signum.supreme.sign.checkKeyRoundTrip
import at.asitplus.signum.supreme.sign.signatureSuites
import at.asitplus.testballoon.matrix.*
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.encodeToJsonElement
import kotlin.random.Random
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds


/** A digest that the Keychain's key metadata cannot record. */
private object UnknownDigest : Digest {
    override val sourceRepresentation get() = SourceRepresentationStorage()
    override val name get() = "IosKeychainProviderTest"
    override val inputBlockSize = 512.bit
    override val outputLength = 256.bit
}

private class UnknownDigestCase(val name: String, val configure: IosSigningKeyConfiguration.() -> Unit)

val IosKeychainProviderTest by matrixSuite {
    signatureSuites("Create, sign, reload", TestSuites.REPRESENTATIVE, SignerTarget.IOS_KEYCHAIN) { suite ->
        "keys sign verifiably before and after reloading" {
            IosKeychainProvider.checkKeyRoundTrip(suite)
        }
    }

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

    "Creating a key for a digest that the Keychain does not know throws and creates no key" - {
        data(
            listOf(
                UnknownDigestCase("EC") { ec { digests = setOf(UnknownDigest) } },
                UnknownDigestCase("EC, next to a built-in digest") { ec { digests = setOf(Digest.SHA256, UnknownDigest) } },
                UnknownDigestCase("RSA") { rsa { digests = setOf(UnknownDigest) } },
                UnknownDigestCase("RSA, next to a built-in digest") { rsa { digests = setOf(Digest.SHA256, UnknownDigest) } },
            ),
            nameFn = { it.name },
        ) test { case ->
            val alias = Random.azString(32)
            try {
                shouldThrow<UnsupportedCryptoException> {
                    IosKeychainProvider.createSigningKey(alias) { case.configure(this) }
                }
                shouldThrow<NoSuchElementException> { IosKeychainProvider.getSignerForKey(alias) }
            } finally {
                IosKeychainProvider.deleteSigningKey(alias)
            }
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

    "Protection class of persisted keys" - {
        data(
            IosSecureEnclaveConfiguration.Availability.entries.flatMap { availability ->
                listOf(false, true).map { allowBackup -> availability to allowBackup }
            },
            nameFn = { (availability, allowBackup) -> "$availability, ${if (allowBackup) "backup" else "this device only"}" },
        ) - { (availability, allowBackup) ->
            val expected = expectedAccessibility(availability, allowBackup)

            // the simulator reports software private keys as Secure Enclave keys with kSecAttrAccessibleAlways, so
            // this is checked on devices only
            if (!isSimulator) "the private key gets the configured class" {
                withKey(availability, allowBackup) { alias ->
                    storedAccessibility(alias, kSecAttrKeyClassPrivate) shouldBe expected
                }
            }

            "the public key gets the configured class" {
                withKey(availability, allowBackup) { alias ->
                    storedAccessibility(alias, kSecAttrKeyClassPublic) shouldBe expected
                }
            }
        }
    }

    // The simulator emulates a Secure Enclave, so the Secure Enclave case runs there as well.
    "Secure Enclave keys are told apart from software keys" - {
        data(
            listOf<Triple<String, Boolean, IosSigningKeyConfiguration.() -> Unit>>(
                Triple("EC with REQUIRED", true) { ec { curve = ECCurve.SECP_256_R_1 }; hardware { backing = REQUIRED } },
                Triple("EC with DISCOURAGED", false) { ec { curve = ECCurve.SECP_256_R_1 }; hardware { backing = DISCOURAGED } },
                Triple("EC by default", false) { ec { curve = ECCurve.SECP_256_R_1 } },
                Triple("RSA by default", false) { rsa { bits = 2048 } },
            ) + IosSecureEnclaveConfiguration.Availability.entries.map {
                Triple<String, Boolean, IosSigningKeyConfiguration.() -> Unit>("software EC, available $it", false) {
                    ec { curve = ECCurve.SECP_256_R_1 }; hardware { backing = DISCOURAGED; availability = it }
                }
            },
            nameFn = { (name, _, _) -> name },
        ) - { (_, expected, configure) ->
            suspend fun withConfiguredKey(block: suspend (String, IosSigner) -> Unit) {
                val alias = Random.azString(32)
                try {
                    block(alias, IosKeychainProvider.createSigningKey(alias, configure))
                } finally {
                    IosKeychainProvider.deleteSigningKey(alias)
                }
            }
            "after creation" {
                withConfiguredKey { _, signer -> signer.isSecureEnclaveBacked() shouldBe expected }
            }
            "after reloading" {
                withConfiguredKey { alias, _ ->
                    IosKeychainProvider.getSignerForKey(alias).isSecureEnclaveBacked() shouldBe expected
                }
            }
        }

        "and a deleted key is an error, not a software key" {
            val alias = Random.azString(32)
            val signer = IosKeychainProvider.createSigningKey(alias)
            IosKeychainProvider.deleteSigningKey(alias)
            shouldThrow<CFCryptoOperationFailed> { signer.isSecureEnclaveBacked() }
        }
    }

    "An unlock that fails while signing" - {
        "is reported as UnlockFailed when the caller is still active" {
            val signer = UnlockFailingSigner(cancelCaller = null)
            signer.sign(byteArrayOf(1, 2, 3)).shouldBeInstanceOf<SignatureResult.Failure>()
                .problem.shouldBeInstanceOf<UnlockFailed>()
        }

        "is reported as cancellation when the caller was cancelled, i.e. the prompt was dismissed" {
            val caller = Job()
            val signer = UnlockFailingSigner(cancelCaller = caller)
            shouldThrow<CancellationException> {
                withContext(caller) { signer.sign(byteArrayOf(1, 2, 3)) }
            }
        }
    }

}


/**
 * A signer that needs authentication for every use and whose native operation fails like a dismissed unlock prompt
 * (`errSecUserCanceled`). If [cancelCaller] is set, it is cancelled first, as when the caller is cancelled while the
 * prompt is showing: the signer then invalidates the prompt, and the native call fails this way.
 */
private class UnlockFailingSigner(private val cancelCaller: Job?) : IosSigner(
    "unlock-failing",
    IosKeyMetadata(
        attestation = null,
        rawUnlockTimeout = Duration.ZERO,
        algSpecific = Json.encodeToJsonElement(IosKeyAlgSpecificMetadata.ECDSA(setOf(Digest.SHA256))),
    ),
    IosSignerConfiguration(),
) {
    override val publicKey: EcdsaPublicKey = with(EcdsaPublicKey) { ECCurve.SECP_256_R_1.generator.asPublicKey() }
    override val secKeyType: CFStringRef? get() = null
    override suspend fun isSecureEnclaveBacked() = false
    override val signatureAlgorithm = EcdsaAlgorithm.withSHA256
    override fun bytesToSignature(sigBytes: ByteArray) = signatureAlgorithm.parseSecKeySignature(sigBytes)

    override suspend fun signNative(data: SignatureInput, signingConfig: IosSignerSigningConfiguration): ByteArray {
        cancelCaller?.cancel()
        throw CFCryptoOperationFailed("sign", errSecUserCanceled)
    }
}

@Suppress("DEPRECATION") // kSecAttrAccessibleAlways*, which Supreme still maps ALWAYS to
private fun expectedAccessibility(availability: IosSecureEnclaveConfiguration.Availability, allowBackup: Boolean) =
    when (availability) {
        IosSecureEnclaveConfiguration.Availability.ALWAYS ->
            if (allowBackup) kSecAttrAccessibleAlways else kSecAttrAccessibleAlwaysThisDeviceOnly
        IosSecureEnclaveConfiguration.Availability.AFTER_FIRST_UNLOCK ->
            if (allowBackup) kSecAttrAccessibleAfterFirstUnlock else kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        IosSecureEnclaveConfiguration.Availability.WHILE_UNLOCKED ->
            if (allowBackup) kSecAttrAccessibleWhenUnlocked else kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    }.toKotlinString()

private val isSimulator = NSProcessInfo.processInfo.environment["SIMULATOR_UDID"] != null

/** Creates a software key with the given availability under a fresh alias, runs [block] and deletes the key again. */
private suspend fun withKey(
    availability: IosSecureEnclaveConfiguration.Availability,
    allowBackup: Boolean,
    block: suspend (alias: String) -> Unit,
) {
    val alias = Random.azString(32)
    try {
        IosKeychainProvider.createSigningKey(alias) {
            hardware {
                this.availability = availability
                this.allowBackup = allowBackup
            }
        }.alias shouldBe alias
        block(alias)
    } finally {
        IosKeychainProvider.deleteSigningKey(alias)
    }
}

/** Reads the protection class of the [keyClass] SecKey of [alias] straight from the Keychain. */
private fun storedAccessibility(alias: String, keyClass: CFStringRef?): String? = memScoped {
    val result = alloc<CFDictionaryRefVar>()
    val status = SecItemCopyMatching(cfDictionaryOf(
        kSecClass to kSecClassKey,
        kSecAttrKeyClass to keyClass,
        kSecAttrApplicationLabel to alias,
        kSecReturnAttributes to true,
        kSecMatchLimit to kSecMatchLimitOne,
    ), result.ptr.reinterpret())
    check(status == errSecSuccess) { "SecItemCopyMatching failed: $status" }
    result.value!!.also { defer { CFRelease(it) } }.getAndTake<String?>(kSecAttrAccessible)
}
