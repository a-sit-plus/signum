@file:OptIn(ExperimentalForeignApi::class, SignumInternals::class)

package at.asitplus.signum.supreme.os

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.*
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.internals.*
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.signum.supreme.sign.SupremeCCVerifier
import at.asitplus.signum.supreme.sign.SupremeCCVerifierProvider
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.memScoped
import kotlinx.serialization.json.JsonPrimitive
import platform.CoreFoundation.CFDictionaryRef
import platform.CoreFoundation.CFRelease
import platform.CoreFoundation.CFRetain
import platform.CoreFoundation.CFStringRef
import platform.Foundation.CFBridgingRelease
import platform.Foundation.CFBridgingRetain
import platform.Foundation.NSBundle
import platform.Foundation.NSData
import platform.LocalAuthentication.LAContext
import platform.Security.*
import kotlin.uuid.Uuid

private object ExternalSha224 : SignatureAlgorithm {
    override val sourceRepresentation = SourceRepresentationStorage()
}

private class Sha224Options : DSL.Data() {
    var allowSigning = true
}

private val PlatformSigningKeyConfigurationBase<*>.sha224
    get() = _algSpecific.option("external.ecdsa.sha224", ::Sha224Options)

private val SignerConfiguration.failExternalSigner
    get() = childOrNull("external.test.fail") { DSL.Data() }

private class ExternalSha224Signer(
    alias: String,
    override val publicKey: EcdsaPublicKey,
    metadata: IosKeyMetadata,
    config: IosSignerConfiguration,
) : IosSigner(alias, metadata, config) {
    override val secKeyType get() = kSecAttrKeyTypeEC
    override suspend fun isSecureEnclaveBacked() = isSecKeySecureEnclaveBacked()
    override val signatureAlgorithm = ExternalSha224
    override fun bytesToSignature(sigBytes: ByteArray) = signatureAlgorithm.parseSecKeySignature(sigBytes)
}

private object ExternalSha224Provider :
    IosKeychainOperationsProvider, IosMappingProvider, SignatureVerifierProvider {

    private val algorithmMetadata = JsonPrimitive("external.ecdsa.sha224")

    override suspend fun getOperationsBundle(config: IosSigningKeyConfiguration): IosKeychainOperationsProvider.OperationsBundle? {
        val options = config.sha224.v ?: return null
        return object : IosKeychainOperationsProvider.OperationsBundle {
            override fun CFDictionaryInitScope.initTopLevelDictionary() {
                kSecAttrKeyType mapsTo kSecAttrKeyTypeEC
                kSecAttrKeySizeInBits mapsTo 256
            }

            override fun CFDictionaryInitScope.initPrivateKeyDictionary() {}

            override fun GetKeyPurposes() = IosKeyPurposes(signing = options.allowSigning)

            override fun GetAlgSpecificMetadata() = algorithmMetadata
        }
    }

    override suspend fun makeIosSigner(
        alias: String, publicKey: PublicKey, metadata: IosKeyMetadata, config: IosSignerConfiguration,
    ): IosSigner? {
        if (metadata.algSpecific != algorithmMetadata || publicKey !is EcdsaPublicKey) return null
        check(config.failExternalSigner.v == null) { "external signer setup failed" }
        return ExternalSha224Signer(alias, publicKey, metadata, config)
    }

    override fun signatureAlgorithmToSecKeyAlgorithm(algorithm: SignatureAlgorithm) =
        kSecKeyAlgorithmECDSASignatureMessageX962SHA224.takeIf { algorithm === ExternalSha224 }

    override fun parseSignatureBytes(algorithm: SignatureAlgorithm, sigBytes: ByteArray): Signature? =
        if (algorithm === ExternalSha224) EcdsaSignature.fromRawSignatureValue(sigBytes).withCurve(ECCurve.SECP_256_R_1)
        else null

    override suspend fun verifierFor(
        algorithm: SignatureAlgorithm, key: PublicKey, config: VerifierConfiguration,
    ): SignatureVerifier? {
        if (algorithm !== ExternalSha224 || key !is EcdsaPublicKey) return null
        return object : SupremeCCVerifier() {
            override val signatureAlgorithm = ExternalSha224
            override val publicKey = key
        }
    }
}

/** Stand-in for a CryptoKit adapter: a software P-256 key whose only handle is an opaque byte blob. */
private class OpaqueOptions : DSL.Data()

private val PlatformSigningKeyConfigurationBase<*>.opaqueP256
    get() = _algSpecific.option("external.opaque.p256", ::OpaqueOptions)

private val opaqueAlgorithmMetadata = JsonPrimitive("external.opaque.p256")

/** Aliases with this prefix make [ExternalOpaqueProvider.generateOpaqueKey] fail after it claimed the request. */
private const val OPAQUE_GENERATION_FAILURE = "external-ios-opaque-genfail-"

private fun privateKeyFromBlob(blob: ByteArray): OwnedCFValue<SecKeyRef> = memScoped {
    OwnedCFValue(corecall {
        SecKeyCreateWithData(blob.toNSData().giveToCF(), createCFDictionary {
            kSecAttrKeyType mapsTo kSecAttrKeyTypeECSECPrimeRandom
            kSecAttrKeyClass mapsTo kSecAttrKeyClassPrivate
        }, error)
    })
}

private class ExternalOpaqueSigner(
    alias: String,
    override val publicKey: EcdsaPublicKey,
    metadata: IosKeyMetadata,
    config: IosSignerConfiguration,
) : IosSigner(alias, metadata, config) {
    val seenContexts = mutableListOf<LAContext?>()
    override val secKeyType: CFStringRef? get() = null
    /** The blob is a plain P-256 key, which only ever exists in software. */
    override suspend fun isSecureEnclaveBacked() = false
    override val signatureAlgorithm = EcdsaAlgorithm.withSHA256
    override fun bytesToSignature(sigBytes: ByteArray) = signatureAlgorithm.parseSecKeySignature(sigBytes)

    override suspend fun signNative(data: SignatureInput, signingConfig: IosSignerSigningConfiguration): ByteArray {
        val plaintext = data.collapsed().data.single()
        val blob = loadOpaqueKeyBlob()
        return withUnlockContext(signingConfig) { ctx ->
            seenContexts += ctx
            val key = privateKeyFromBlob(blob)
            memScoped {
                check(SecKeyCopyPublicKey(key.value).adopt().value.toPublicKey() == publicKey) { "Stored key does not match $alias" }
                corecall {
                    SecKeyCreateSignature(key.value, kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
                        plaintext.toNSData().giveToCF(), error)
                }.takeFromCF<NSData>().toByteArray()
            }
        }
    }
}

private object ExternalOpaqueProvider : IosKeychainOperationsProvider {
    var lastAccessControl: SecAccessControlRef? = null

    override suspend fun getOperationsBundle(config: IosSigningKeyConfiguration) = null

    override suspend fun generateOpaqueKey(
        alias: String, config: IosSigningKeyConfiguration, accessControl: SecAccessControlRef,
    ): IosOpaqueKey? {
        config.opaqueP256.v ?: return null
        check(!alias.startsWith(OPAQUE_GENERATION_FAILURE)) { "opaque backend failed" }
        lastAccessControl = accessControl
        return memScoped {
            val key = OwnedCFValue(corecall {
                SecKeyCreateRandomKey(createCFDictionary {
                    kSecAttrKeyType mapsTo kSecAttrKeyTypeECSECPrimeRandom
                    kSecAttrKeySizeInBits mapsTo 256
                }, error)
            })
            val blob = corecall { SecKeyCopyExternalRepresentation(key.value, error) }.takeFromCF<NSData>().toByteArray()
            IosOpaqueKey(
                publicKey = SecKeyCopyPublicKey(key.value).adopt().value.toPublicKey(),
                keyBlob = blob,
                usedSecureEnclave = false,
                algSpecific = opaqueAlgorithmMetadata,
            )
        }
    }

    override suspend fun makeIosSigner(
        alias: String, publicKey: PublicKey, metadata: IosKeyMetadata, config: IosSignerConfiguration,
    ): IosSigner? {
        if (metadata.algSpecific != opaqueAlgorithmMetadata || publicKey !is EcdsaPublicKey) return null
        check(config.failExternalSigner.v == null) { "external signer setup failed" }
        return ExternalOpaqueSigner(alias, publicKey, metadata, config)
    }
}

/** Moves a freshly created key pair to the bundle-id-scoped tags Supreme used before #442. */
private fun retagAsLegacy(alias: String) {
    fun CFStringRef?.string() = CFBridgingRelease(CFRetain(this)) as String
    val bundleId = checkNotNull(NSBundle.mainBundle.bundleIdentifier)
    for ((keyClass, tag) in listOf(
        kSecAttrKeyClassPublic to "supreme.publickey",
        kSecAttrKeyClassPrivate to "supreme.privatekey",
    )) {
        val query = CFBridgingRetain(mapOf(
            kSecClass.string() to kSecClassKey.string(),
            kSecAttrKeyClass.string() to keyClass.string(),
            kSecAttrApplicationLabel.string() to alias,
            kSecAttrApplicationTag.string() to tag,
        )) as CFDictionaryRef
        val update = CFBridgingRetain(mapOf(kSecAttrApplicationTag.string() to "$tag-$bundleId")) as CFDictionaryRef
        try {
            val status = SecItemUpdate(query, update)
            check(status == errSecSuccess) { "Retagging the legacy alias fixture failed with status $status" }
        } finally {
            CFRelease(query)
            CFRelease(update)
        }
    }
}

// Sequential, like the other Keychain suites: the simulator's Keychain has failed a concurrent run of this suite with
// errSecMissingEntitlement (-34018) in the middle of it.
val ExternalIosAliasTest by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installSupreme()
    ServiceLoader.register<IosKeychainOperationsProvider>(ExternalSha224Provider)
    ServiceLoader.register<IosMappingProvider>(ExternalSha224Provider)
    ServiceLoader.register<SignatureVerifierProvider>(ExternalSha224Provider)
    ServiceLoader.register<IosKeychainOperationsProvider>(ExternalOpaqueProvider)

    "built-in aliases round trip through the platform signing provider" {
        val provider = PlatformSigningProvider
        val alias = "external-ios-ec-${Uuid.random()}"
        try {
            val created = provider.createSigningKey(alias).shouldBeInstanceOf<IosSigner.ECDSA>()
            val loaded = provider.getSignerForKey(alias).shouldBeInstanceOf<IosSigner.ECDSA>()
            loaded.publicKey shouldBe created.publicKey
            val data = byteArrayOf(1, 2, 3)
            val signature = loaded.sign(data).signature
            loaded.signatureAlgorithm.verifierFor(created.publicKey).verify(data, signature) shouldBe
                SignatureVerifier.Success
        } finally {
            provider.deleteSigningKey(alias)
        }
        shouldThrow<NoSuchElementException> { provider.getSignerForKey(alias) }
    }

    "legacy bundle-tagged aliases still load, sign, block duplicates, and delete" {
        val provider = PlatformSigningProvider
        val alias = "external-ios-legacy-${Uuid.random()}"
        try {
            val original = provider.createSigningKey(alias)
            retagAsLegacy(alias)
            shouldThrow<NoSuchElementException> { provider.createSigningKey(alias) }
            val loaded = provider.getSignerForKey(alias)
            loaded.publicKey shouldBe original.publicKey
            loaded.shouldBeInstanceOf<IosSigner>().isSecureEnclaveBacked() shouldBe false
            val data = byteArrayOf(1, 2, 3)
            loaded.signatureAlgorithm.verifierFor(loaded.publicKey).verify(data, loaded.sign(data).signature) shouldBe
                SignatureVerifier.Success
        } finally {
            provider.deleteSigningKey(alias)
        }
        shouldThrow<NoSuchElementException> { provider.getSignerForKey(alias) }
        // deletion removed the legacy records, so the alias is free again
        try {
            provider.createSigningKey(alias)
        } finally {
            provider.deleteSigningKey(alias)
        }
    }

    "external SHA-224 reuses native generation, metadata, key lookup, and signing" {
        val provider = PlatformSigningProvider
        val alias = "external-ios-sha224-${Uuid.random()}"
        val message = byteArrayOf(1, 2, 3)
        try {
            val created = provider.createSigningKey(alias) { sha224 {} }.shouldBeInstanceOf<ExternalSha224Signer>()
            created.signatureAlgorithm shouldBe ExternalSha224
            created.needsAuthentication shouldBe false
            shouldThrow<NoSuchElementException> { provider.createSigningKey(alias) { sha224 {} } }

            val loaded = provider.getSignerForKey(alias).shouldBeInstanceOf<ExternalSha224Signer>()
            (loaded === created) shouldBe false
            loaded.publicKey shouldBe created.publicKey
            loaded.signatureAlgorithm shouldBe ExternalSha224
            lateinit var config: VerifierConfiguration
            val verifier = ExternalSha224.verifierFor(loaded.publicKey) { config = this }
            SupremeCCVerifierProvider.verifierFor(ExternalSha224, loaded.publicKey, config) shouldBe null
            val signature = loaded.sign(message).signature
            verifier.verify(message, signature) shouldBe SignatureVerifier.Success
            shouldThrow<InvalidSignature> { verifier.verify(byteArrayOf(4, 5, 6), signature) }
        } finally {
            provider.deleteSigningKey(alias)
        }
        shouldThrow<NoSuchElementException> { provider.getSignerForKey(alias) }
    }

    data(
        "external SecKey signers tell Secure Enclave keys apart", listOf(true, false),
        nameFn = { if (it) "Secure Enclave" else "software" },
    ) test { enclave ->
        val provider = PlatformSigningProvider
        val alias = "external-ios-enclave-${Uuid.random()}"
        try {
            provider.createSigningKey(alias) {
                sha224 {}
                hardware { backing = if (enclave) REQUIRED else DISCOURAGED }
            }
            provider.getSignerForKey(alias).shouldBeInstanceOf<ExternalSha224Signer>().isSecureEnclaveBacked() shouldBe enclave
        } finally {
            provider.deleteSigningKey(alias)
        }
    }

    "external signer preserves the native signing permission" {
        val provider = PlatformSigningProvider
        val alias = "external-ios-denied-${Uuid.random()}"
        try {
            provider.createSigningKey(alias) { sha224 { allowSigning = false } }
            val loaded = provider.getSignerForKey(alias).shouldBeInstanceOf<ExternalSha224Signer>()
            shouldThrow<IllegalArgumentException> { loaded.sign(byteArrayOf(1)).signature }
        } finally {
            provider.deleteSigningKey(alias)
        }
    }

    "external signer construction failure cleans up the generated keys" {
        val provider = PlatformSigningProvider
        val alias = "external-ios-failure-${Uuid.random()}"
        try {
            shouldThrow<UnsupportedCryptoException> {
                provider.createSigningKey(alias) {
                    sha224 {}
                    signer { failExternalSigner {} }
                }
            }
            shouldThrow<NoSuchElementException> { provider.getSignerForKey(alias) }
            provider.createSigningKey(alias) { sha224 {} }.shouldBeInstanceOf<ExternalSha224Signer>()
        } finally {
            provider.deleteSigningKey(alias)
        }
    }

    "external opaque keys reuse alias lifecycle, metadata, and the signing flow" {
        val provider = PlatformSigningProvider
        val alias = "external-ios-opaque-${Uuid.random()}"
        val message = byteArrayOf(1, 2, 3)
        try {
            val created = provider.createSigningKey(alias) { opaqueP256 {} }.shouldBeInstanceOf<ExternalOpaqueSigner>()
            ExternalOpaqueProvider.lastAccessControl shouldNotBe null
            created.needsAuthentication shouldBe false
            val verifier = created.signatureAlgorithm.verifierFor(created.publicKey)
            verifier.verify(message, created.sign(message).signature) shouldBe SignatureVerifier.Success
            created.seenContexts shouldBe listOf(null)

            shouldThrow<NoSuchElementException> { provider.createSigningKey(alias) }
            shouldThrow<NoSuchElementException> { provider.createSigningKey(alias) { opaqueP256 {} } }

            val loaded = provider.getSignerForKey(alias).shouldBeInstanceOf<ExternalOpaqueSigner>()
            (loaded === created) shouldBe false
            loaded.publicKey shouldBe created.publicKey
            verifier.verify(message, loaded.sign(message).signature) shouldBe SignatureVerifier.Success
        } finally {
            provider.deleteSigningKey(alias)
        }
        shouldThrow<NoSuchElementException> { provider.getSignerForKey(alias) }
        provider.createSigningKey(alias) { opaqueP256 {} }
        provider.deleteSigningKey(alias)
    }

    "opaque keys cannot shadow an existing SecKey alias" {
        val provider = PlatformSigningProvider
        val alias = "external-ios-opaque-shadow-${Uuid.random()}"
        try {
            val original = provider.createSigningKey(alias)
            shouldThrow<NoSuchElementException> { provider.createSigningKey(alias) { opaqueP256 {} } }
            provider.getSignerForKey(alias).publicKey shouldBe original.publicKey
        } finally {
            provider.deleteSigningKey(alias)
        }
    }

    "opaque key creation rolls back when signer construction or required backing fails" {
        val provider = PlatformSigningProvider
        val alias = "external-ios-opaque-failure-${Uuid.random()}"
        try {
            shouldThrow<UnsupportedCryptoException> {
                provider.createSigningKey(alias) {
                    opaqueP256 {}
                    signer { failExternalSigner {} }
                }
            }
            shouldThrow<NoSuchElementException> { provider.getSignerForKey(alias) }
            shouldThrow<UnsupportedCryptoException> {
                provider.createSigningKey(alias) {
                    opaqueP256 {}
                    hardware { backing = REQUIRED }
                }
            }
            shouldThrow<NoSuchElementException> { provider.getSignerForKey(alias) }
            provider.createSigningKey(alias) { opaqueP256 {} }.shouldBeInstanceOf<ExternalOpaqueSigner>()
        } finally {
            provider.deleteSigningKey(alias)
        }
    }

    "opaque generation failure leaves no alias" {
        val provider = PlatformSigningProvider
        val alias = OPAQUE_GENERATION_FAILURE + Uuid.random()
        try {
            shouldThrow<UnsupportedCryptoException> { provider.createSigningKey(alias) { opaqueP256 {} } }
            shouldThrow<NoSuchElementException> { provider.getSignerForKey(alias) }
        } finally {
            provider.deleteSigningKey(alias)
        }
    }

    "PREFERRED backing accepts an opaque key outside the Secure Enclave" {
        val provider = PlatformSigningProvider
        val alias = "external-ios-opaque-preferred-${Uuid.random()}"
        try {
            provider.createSigningKey(alias) {
                opaqueP256 {}
                hardware { backing = PREFERRED }
            }.shouldBeInstanceOf<ExternalOpaqueSigner>()
        } finally {
            provider.deleteSigningKey(alias)
        }
    }
}
