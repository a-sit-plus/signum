@file:OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)

package at.asitplus.signum.supreme.sign.mldsa

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.DISCOURAGED
import at.asitplus.signum.dsl.EphemeralSignerConfiguration
import at.asitplus.signum.dsl.InMemorySignerConfiguration
import at.asitplus.signum.dsl.IosSignerConfiguration
import at.asitplus.signum.dsl.IosSignerSigningConfiguration
import at.asitplus.signum.dsl.IosSigningKeyConfiguration
import at.asitplus.signum.dsl.PREFERRED
import at.asitplus.signum.dsl.REQUIRED
import at.asitplus.signum.dsl.VerifierConfiguration
import at.asitplus.signum.dsl.hardware
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.dsl.protection
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.sign.InMemoryKeysProvider
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureInput
import at.asitplus.signum.indispensable.sign.SignatureResult
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.SignatureVerifierProvider
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.UnlockFailed
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPrivateKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKeyDerivationProvider
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm
import at.asitplus.signum.supreme.os.IosKeyMetadata
import at.asitplus.signum.supreme.os.IosKeychainOperationsProvider
import at.asitplus.signum.supreme.os.IosOpaqueKey
import at.asitplus.signum.supreme.os.IosSigner
import at.asitplus.signum.supreme.sign.mldsa.internal.ios.SignumMlDsa
import at.asitplus.signum.supreme.sign.mldsa.internal.ios.SignumMlDsaErrorCodeInvalidKey
import at.asitplus.signum.supreme.sign.mldsa.internal.ios.SignumMlDsaErrorCodeUnlockFailed
import at.asitplus.signum.supreme.sign.mldsa.internal.ios.SignumMlDsaKey
import at.asitplus.signum.supreme.sign.mldsa.internal.ios.SignumMlDsaErrorCodeUnsupported
import kotlinx.cinterop.BetaInteropApi
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.ObjCObjectVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.encodeToJsonElement
import platform.Foundation.NSData
import platform.Foundation.NSError
import platform.Foundation.create
import platform.LocalAuthentication.LAContext
import platform.Security.SecAccessControlRef
import platform.posix.memcpy

private fun ByteArray.toNSData(): NSData = usePinned {
    NSData.create(bytes = if (isEmpty()) null else it.addressOf(0), length = size.toULong())
}

private fun NSData.toByteArray(): ByteArray = ByteArray(length.toInt()).also { out ->
    if (out.isNotEmpty()) out.usePinned { memcpy(it.addressOf(0), bytes, length) }
}

/** The parameter-set identifier the CryptoKit shim expects. */
private val MlDsaParameterSet.cryptoKitId: Long
    get() = when (this) {
        MlDsaParameterSet.ML_DSA_65 -> 65L
        MlDsaParameterSet.ML_DSA_87 -> 87L
    }

/**
 * Whether CryptoKit on this device supports [this] parameter set, optionally inside the Secure Enclave.
 * The simulator counts as having a Secure Enclave, which it emulates in software.
 */
fun MlDsaParameterSet.isSupportedByCryptoKit(secureEnclave: Boolean): Boolean =
    SignumMlDsa.isSupported(cryptoKitId, secureEnclave)

private fun NSError.toKotlinException(operation: String): Throwable = when (code) {
    SignumMlDsaErrorCodeUnlockFailed -> UnlockFailed(localizedDescription)
    SignumMlDsaErrorCodeInvalidKey -> IllegalArgumentException("$operation: $localizedDescription")
    SignumMlDsaErrorCodeUnsupported -> UnsupportedCryptoException("$operation: $localizedDescription")
    else -> IllegalStateException("$operation: $localizedDescription")
}

private inline fun <T : Any> callShim(operation: String, block: (kotlinx.cinterop.CPointer<ObjCObjectVar<NSError?>>) -> T?): T =
    memScoped {
        val error = alloc<ObjCObjectVar<NSError?>>()
        block(error.ptr) ?: throw (error.value?.toKotlinException(operation)
            ?: IllegalStateException("$operation failed without an error"))
    }

/**
 * An in-memory (software) CryptoKit ML-DSA signer: ephemeral keys and keys imported from an [MlDsaPrivateKey].
 * [keyBlob] is CryptoKit's `integrityCheckedRepresentation`, [seed] the FIPS 204 seed that the key exports as.
 */
private class MlDsaIosEphemeralSigner(
    override val publicKey: MlDsaPublicKey,
    private val keyBlob: NSData,
    private val seed: ByteArray,
) : Signer.WithExportableKey {
    override val signatureAlgorithm get() = publicKey.signatureAlgorithm
    override val mayRequireUserUnlock = false

    /** Exports the key with its seed (CryptoKit has no expanded-key representation) and its public key. */
    @SecretExposure
    override suspend fun exportPrivateKey(): MlDsaPrivateKey.WithPublicKey =
        MlDsaPrivateKey.WithPublicKey(publicKey.parameterSet, seed, null, publicKey)

    override suspend fun sign(data: SignatureInput) = SignatureResult.make {
        require(data.format == null) { "Pure ML-DSA requires the original message" }
        val result = callShim("ML-DSA signing") { error ->
            SignumMlDsa.sign(
                publicKey.parameterSet.cryptoKitId,
                keyBlob = keyBlob,
                context = null,
                message = data.collapsed().data.single().toNSData(),
                error = error,
            )
        }
        MlDsaSignature(result.signature.toByteArray())
    }
}

/** A software CryptoKit key restored from [seed]; with [publicKey], CryptoKit checks that the seed generates it. */
private fun importSeed(set: MlDsaParameterSet, seed: ByteArray, publicKey: MlDsaPublicKey?) =
    callShim("ML-DSA key import") { error ->
        SignumMlDsa.importSeed(set.cryptoKitId, seed = seed.toNSData(), publicKey = publicKey?.rawBytes?.toNSData(), error = error)
    }

private class MlDsaIosVerifier(
    override val signatureAlgorithm: MlDsaSignatureAlgorithm,
    override val publicKey: MlDsaPublicKey,
) : SignatureVerifier {
    private val rawPublicKey = publicKey.rawBytes.toNSData()

    override suspend fun verify(data: SignatureInput, sig: Signature): SignatureVerifier.Success {
        require(data.format == null) { "Pure ML-DSA requires the original message" }
        val signature = signatureAlgorithm.requireValidSignature(sig)
        if (!SignumMlDsa.verify(
                publicKey.parameterSet.cryptoKitId,
                rawPublicKey,
                data.collapsed().data.single().toNSData(),
                signature.rawBytes.toNSData(),
            )
        ) throw InvalidSignature("Signature is cryptographically invalid")
        return SignatureVerifier.Success
    }
}

/**
 * In-memory ML-DSA on iOS, with CryptoKit (iOS 26 and later): ephemeral keys, signers for [MlDsaPrivateKey]s,
 * public-key derivation and verification.
 *
 * CryptoKit restores private keys only from their 32-byte seed, so keys must carry one (the RFC 9881 `seed` and `both`
 * forms). In the `both` form, the expanded key is not used and cannot be checked against the seed. Keys with only the
 * expanded key are unsupported ([UnsupportedCryptoException]): the seed cannot be recovered from it. Ephemeral keys
 * export as [MlDsaPrivateKey.WithPublicKey] with their seed.
 */
private object MlDsaIosSoftwareOperations : InMemoryKeysProvider, SignatureVerifierProvider, MlDsaPublicKeyDerivationProvider {
    override suspend fun makeEphemeralSigner(config: EphemeralSignerConfiguration): Signer.WithExportableKey? {
        val set = config.mlDsa.v?.parameterSet ?: return null
        val key = callShim("ML-DSA key generation") { error ->
            SignumMlDsa.generate(set.cryptoKitId, accessControl = null, secureEnclave = false, error = error)
        }
        return key.toSigner(set)
    }

    private fun SignumMlDsaKey.toSigner(set: MlDsaParameterSet) = MlDsaIosEphemeralSigner(
        MlDsaPublicKey(set, publicKey.toByteArray()),
        keyBlob,
        checkNotNull(seed) { "CryptoKit returned a software ML-DSA key without a seed" }.toByteArray(),
    )

    /** Signs with [privateKey] if it carries a seed. CryptoKit checks that the seed generates the public key. */
    @OptIn(SecretExposure::class)
    override suspend fun createSignerForKey(
        algorithm: SignatureAlgorithm,
        privateKey: PrivateKey.WithPublicKey,
        config: InMemorySignerConfiguration,
    ): Signer.WithExportableKey? {
        if (algorithm !is MlDsaSignatureAlgorithm || privateKey !is MlDsaPrivateKey) return null
        val publicKey = algorithm.requireMatchingKey(privateKey.publicKey)
        val seed = privateKey.seed ?: throw UnsupportedCryptoException(
            "CryptoKit cannot import an ML-DSA private key without its seed (expanded-key-only form)"
        )
        val imported = importSeed(publicKey.parameterSet, seed, publicKey)
        require(imported.publicKey.toByteArray().contentEquals(publicKey.rawBytes)) {
            "The ML-DSA public key does not match the private key"
        }
        return imported.toSigner(publicKey.parameterSet)
    }

    /** Derives the public key from the seed; declines keys without one. */
    @OptIn(SecretExposure::class)
    override fun derivePublicKey(privateKey: MlDsaPrivateKey): MlDsaPublicKey? {
        val seed = privateKey.seed ?: return null
        val set = privateKey.parameterSet
        if (!set.isSupportedByCryptoKit(secureEnclave = false)) return null
        return MlDsaPublicKey(set, importSeed(set, seed, null).publicKey.toByteArray())
    }

    override suspend fun verifierFor(
        algorithm: SignatureAlgorithm,
        key: PublicKey,
        config: VerifierConfiguration,
    ): SignatureVerifier? {
        if (algorithm !is MlDsaSignatureAlgorithm) return null
        val publicKey = algorithm.requireMatchingKey(key)
        if (!publicKey.parameterSet.isSupportedByCryptoKit(secureEnclave = false))
            throw UnsupportedCryptoException("ML-DSA verification requires iOS 26 or later")
        return MlDsaIosVerifier(algorithm, publicKey)
    }
}

/** Persisted with the key (Supreme's opaque-key metadata), so signers can be restored. */
@Serializable
internal data class MlDsaIosKeyMetadata(
    val kind: String = KIND,
    val parameterSet: MlDsaParameterSet,
) {
    companion object {
        const val KIND = "ml-dsa"
        fun from(element: JsonElement?): MlDsaIosKeyMetadata? = element?.let {
            catchingUnwrapped { Json.decodeFromJsonElement<MlDsaIosKeyMetadata>(it) }.getOrNull()?.takeIf { it.kind == KIND }
        }
    }
}

/** A CryptoKit ML-DSA signer (Secure Enclave, or software when hardware backing is discouraged). */
@OptIn(SignumInternals::class)
class IosMlDsaSigner internal constructor(
    alias: String,
    override val publicKey: MlDsaPublicKey,
    metadata: IosKeyMetadata,
    config: IosSignerConfiguration,
) : IosSigner(alias, metadata, config) {
    override val signatureAlgorithm: MlDsaSignatureAlgorithm = publicKey.signatureAlgorithm

    @SignumInternals
    override val secKeyType = null

    override fun bytesToSignature(sigBytes: ByteArray): Signature = MlDsaSignature(sigBytes)

    /**
     * Whether the private key lives in the Secure Enclave: reads the stored key and asks CryptoKit to load it as a Secure
     * Enclave key, which it refuses for software keys. Never prompts the user. Keys in the simulator's emulated Secure
     * Enclave count as well.
     */
    override suspend fun isSecureEnclaveBacked(): Boolean =
        SignumMlDsa.isSecureEnclaveBacked(publicKey.parameterSet.cryptoKitId, keyBlob = loadOpaqueKeyBlob().toNSData())

    /**
     * Restores the key with [context] and signs [message] with it, checking that the restored key matches [publicKey].
     * Cancelled or failed authentication throws [UnlockFailed].
     */
    private suspend fun signWithContext(message: ByteArray, context: LAContext?): ByteArray {
        val blob = loadOpaqueKeyBlob()
        // The shim's header only forward-declares LAContext; both names denote the same Objective-C class.
        @Suppress("CAST_NEVER_SUCCEEDS")
        val shimContext = context as objcnames.classes.LAContext?
        val result = callShim("ML-DSA signing") { error ->
            SignumMlDsa.sign(
                publicKey.parameterSet.cryptoKitId,
                keyBlob = blob.toNSData(),
                context = shimContext,
                message = message.toNSData(),
                error = error,
            )
        }
        check(result.publicKey.toByteArray().contentEquals(publicKey.rawBytes)) {
            "The stored ML-DSA key for alias $alias does not match its public key"
        }
        return result.signature.toByteArray()
    }

    @SignumInternals
    override suspend fun signNative(data: SignatureInput, signingConfig: IosSignerSigningConfiguration): ByteArray =
        withUnlockContext(signingConfig) { context: LAContext? -> signWithContext(data.collapsed().data.single(), context) }

    /**
     * Authenticates ahead of time by performing an authenticated native operation: a Secure Enclave ML-DSA key may
     * require a factor that the device-owner policy does not cover. The signature is discarded; a failed or cancelled
     * authentication throws [UnlockFailed], and Supreme records the authentication for reuse only on success.
     */
    @SignumInternals
    override suspend fun preAuthenticateOpaque(context: LAContext) {
        val _ = signWithContext(byteArrayOf(), context)
    }
}

internal object MlDsaIosOperations : IosKeychainOperationsProvider {
    override suspend fun getOperationsBundle(config: IosSigningKeyConfiguration): IosKeychainOperationsProvider.OperationsBundle? = null

    @SignumInternals
    override suspend fun generateOpaqueKey(alias: String, config: IosSigningKeyConfiguration, accessControl: SecAccessControlRef): IosOpaqueKey? {
        val set = config.mlDsa.v?.parameterSet ?: return null
        val hardware = config.hardware.v
        val protectionRequested = hardware.protection.v != null
        val useSecureEnclave = when (hardware.backing) {
            REQUIRED -> true
            PREFERRED -> set.isSupportedByCryptoKit(secureEnclave = true)
            DISCOURAGED -> false
        }
        if (!set.isSupportedByCryptoKit(useSecureEnclave))
            throw UnsupportedCryptoException(
                "${set.jcaName} is not supported by CryptoKit on this device " +
                        "(requires iOS 26${if (useSecureEnclave) " and a Secure Enclave" else ""})"
            )
        // Software keys are stored as a plain Keychain blob; Supreme only enforces access control inside the Secure Enclave.
        if (!useSecureEnclave && protectionRequested)
            throw UnsupportedCryptoException("Protected ML-DSA keys require the Secure Enclave")

        val key = callShim("ML-DSA key generation") { error ->
            SignumMlDsa.generate(
                set.cryptoKitId,
                accessControl = if (useSecureEnclave) accessControl else null,
                secureEnclave = useSecureEnclave,
                error = error,
            )
        }
        return IosOpaqueKey(
            publicKey = MlDsaPublicKey(set, key.publicKey.toByteArray()),
            keyBlob = key.keyBlob.toByteArray(),
            usedSecureEnclave = SignumMlDsa.isSecureEnclaveBacked(set.cryptoKitId, keyBlob = key.keyBlob),
            algSpecific = Json.encodeToJsonElement(MlDsaIosKeyMetadata(parameterSet = set)),
        )
    }

    override suspend fun makeIosSigner(alias: String, publicKey: PublicKey, metadata: IosKeyMetadata, config: IosSignerConfiguration): IosSigner? {
        if (publicKey !is MlDsaPublicKey) return null
        val stored = MlDsaIosKeyMetadata.from(metadata.algSpecific) ?: return null
        require(stored.parameterSet == publicKey.parameterSet) { "Stored ML-DSA metadata does not match the key of $alias" }
        return IosMlDsaSigner(alias, publicKey, metadata, config)
    }
}

internal actual fun installPlatformMlDsa() {
    ServiceLoader.register<InMemoryKeysProvider>(MlDsaIosSoftwareOperations)
    ServiceLoader.register<SignatureVerifierProvider>(MlDsaIosSoftwareOperations)
    ServiceLoader.register<MlDsaPublicKeyDerivationProvider>(MlDsaIosSoftwareOperations)
    ServiceLoader.register<IosKeychainOperationsProvider>(MlDsaIosOperations)
}
