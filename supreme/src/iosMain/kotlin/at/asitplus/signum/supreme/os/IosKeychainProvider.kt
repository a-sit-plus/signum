@file:OptIn(ExperimentalForeignApi::class)
package at.asitplus.signum.supreme.os

import at.asitplus.signum.supreme.sign.secKeySigningInput
import at.asitplus.awesn1.crypto.X509SignatureValue
import at.asitplus.nonFatalOrThrow
import at.asitplus.signum.CryptoOperationFailed
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.*
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.agree.KeyAgreementPublicValue
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.internals.*
import at.asitplus.signum.supreme.CFCryptoOperationFailed
import at.asitplus.signum.supreme.swiftasync
import io.github.aakira.napier.Napier
import kotlinx.cinterop.*
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.encodeToJsonElement
import platform.CoreFoundation.*
import platform.DeviceCheck.DCAppAttestService
import platform.Foundation.NSBundle
import platform.Foundation.NSData
import platform.LocalAuthentication.*
import platform.Security.*
import kotlin.concurrent.Volatile
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext
import kotlin.math.min
import kotlin.time.Duration
import kotlin.time.TimeSource
import at.asitplus.signum.indispensable.sign.RsaAlgorithm.Padding as RSAPadding

@OptIn(DelicateCoroutinesApi::class)
private val dispatcher = Dispatchers.IO.limitedParallelism(1, "iOS Keychain Operations")

private object KeychainTags {
    /** Bundle-id-free tags used for all newly created keys; tried first on retrieval and deletion. */
    const val PRIVATE_KEYS = "supreme.privatekey"
    const val PUBLIC_KEYS = "supreme.publickey"

    /**
     * Legacy, bundle-id-scoped tags (`supreme.privatekey-<bundleId>`) written by Supreme before #442, kept solely for
     * backwards-compatible lookups, duplicate detection and deletion. Never used for new writes.
     *
     * `bundleIdentifier` is only `null` in bundle-less contexts (a bare CLI binary, an XCTest bundle without a host
     * app). There, the legacy implementation could not create keys, so no legacy key can exist.
     */
    private val legacyBundleId get() = NSBundle.mainBundle.bundleIdentifier
    private val LEGACY_PRIVATE_KEYS get() = legacyBundleId?.let { "supreme.privatekey-$it" }
    private val LEGACY_PUBLIC_KEYS get() = legacyBundleId?.let { "supreme.publickey-$it" }

    /** Tags to try on lookup and deletion, in order: the current tag first, then the legacy one. */
    val PRIVATE_KEY_LOOKUP get() = listOfNotNull(PRIVATE_KEYS, LEGACY_PRIVATE_KEYS)
    val PUBLIC_KEY_LOOKUP get() = listOfNotNull(PUBLIC_KEYS, LEGACY_PUBLIC_KEYS)
    /** Generic-password service of the records holding [IosOpaqueKey]s. */
    const val OPAQUE_KEYS = "supreme.opaquekey"
}

/**
 * Resolve [what] differently based on whether the [vA]lue was [spec]ified.
 *
 * * [spec] = `true`: Check if [valid] contains [vA()][vA], return [vA()][vA] if yes, throw otherwise
 * * [spec] = `false`: Check if [valid] contains exactly one element, if yes, return it, throw otherwise
 */
private inline fun <reified E> resolveOption(what: String, valid: Set<E>, spec: Boolean, vA: ()->E): E =
    when (spec) {
        true -> {
            val v = vA()
            if (!valid.contains(v))
                throw IllegalArgumentException("Key does not support $what $v; supported: ${valid.joinToString(", ")}")
            v
        }
        false -> {
            if (valid.size != 1)
                throw IllegalArgumentException("Key supports multiple ${what}s (${valid.joinToString(", ")}). You need to specify $what in signer configuration.")
            valid.first()
        }
    }

private object LAContextStorage {
    data class SuccessfulAuthentication(
        val authnContext: LAContext, val authnTime: TimeSource.Monotonic.ValueTimeMark)
    var successfulAuthentication: SuccessfulAuthentication? = null
}

/**
 * Per-operation slot for the freshly created [LAContext] that may be showing an unlock prompt, so that cancelling the
 * calling coroutine can dismiss the prompt. Installed by [IosSigner.dismissingPromptOnCancellation].
 */
private class PendingUnlock : AbstractCoroutineContextElement(PendingUnlock) {
    companion object Key : CoroutineContext.Key<PendingUnlock>
    @Volatile var context: LAContext? = null
}

/** Registers [ctx] as the context that may prompt in the current operation, if it is a fresh one. */
private suspend fun trackPrompt(ctx: LAContext?, fresh: Boolean) {
    if (fresh && ctx != null) currentCoroutineContext()[PendingUnlock]?.context = ctx
}

/**
 * A signer backed by an iOS Keychain key.
 *
 * Signing yields a [SignatureResult.Failure] if the user cancels or fails the authentication
 * (see [at.asitplus.signum.indispensable.sign.UnlockFailed]). Pre-hashed input is not supported.
 *
 * RSA-PSS supports only MGF1 using the signature digest, a salt length equal to the digest output length, and trailer
 * field `1`, as required by the iOS Security framework.
 */
@OptIn(SignumInternals::class)
abstract class IosSigner @SignumInternals protected constructor(final override val alias: String,
                       protected val metadata: IosKeyMetadata,
                       private val signerConfig: IosSignerConfiguration)
    : PlatformSigningProviderSigner<IosSignerSigningConfiguration, IosHomebrewAttestation> {

    /** Native key type used to look up this signer's private key in the Keychain. */
    @SignumInternals
    protected abstract val secKeyType: CFStringRef?

    override val mayRequireUserUnlock get() = needsAuthentication

    /** Whether this key requires user authentication before use. */
    val needsAuthentication get() = authenticationTimeout != null

    /** Whether this key requires a fresh user authentication for every use. */
    val needsAuthenticationForEveryUse get() = authenticationTimeout == Duration.ZERO

    /**
     * The effective Signum reuse window for successful user authentication.
     *
     * `null` means that the key does not require user authentication, [Duration.ZERO] means that every use requires
     * authentication, and a positive duration is the time for which Signum may reuse authentication in the provider
     * process.
     *
     * This value is restored from Signum's stored key metadata. It is not an independent readback of an iOS Keychain
     * access-control attribute.
     */
    val authenticationTimeout: Duration? get() = metadata.rawUnlockTimeout
    override val attestation get() = metadata.attestation

    /**
     * Whether the private key lives in the Secure Enclave.
     *
     * Signum does not record this when it creates a key. Implementations must find out from the stored key itself on
     * every call, without prompting the user: signers of Keychain `SecKey`s return [isSecKeySecureEnclaveBacked], signers of
     * other keys ask the framework that holds the key (see [IosKeychainOperationsProvider.generateOpaqueKey]).
     *
     * The simulator emulates a Secure Enclave, so keys created in it count here as well.
     */
    abstract suspend fun isSecureEnclaveBacked(): Boolean

    /**
     * [isSecureEnclaveBacked] for signers whose private key is a Keychain `SecKey` of type [secKeyType]: whether the
     * Keychain attributes the key to the Secure Enclave (`kSecAttrTokenID`). Never prompts the user.
     */
    @SignumInternals
    protected suspend fun isSecKeySecureEnclaveBacked(): Boolean = withContext(dispatcher) {
        val keyType = requireSecKeyType()
        memScoped {
            // same tag order as the private key lookup for signing, so this looks at the key that signs
            for (tag in KeychainTags.PRIVATE_KEY_LOOKUP) {
                val attributes = alloc<CFDictionaryRefVar>()
                val query = createCFDictionary {
                    kSecClass mapsTo kSecClassKey
                    kSecAttrKeyClass mapsTo kSecAttrKeyClassPrivate
                    kSecAttrApplicationLabel mapsTo alias
                    kSecAttrApplicationTag mapsTo tag
                    kSecAttrKeyType mapsTo keyType
                    kSecMatchLimit mapsTo kSecMatchLimitOne
                    kSecReturnAttributes mapsTo true
                    kSecUseAuthenticationUI mapsTo kSecUseAuthenticationUIFail
                }
                when (val status = SecItemCopyMatching(query, attributes.ptr.reinterpret())) {
                    errSecSuccess -> {
                        val found = attributes.value!!.also { defer { CFRelease(it) } }
                        return@memScoped found.getAndTake<String?>(kSecAttrTokenID) == kSecAttrTokenIDSecureEnclave.toKotlinString()
                    }
                    errSecItemNotFound -> {/* try the next tag */}
                    else -> throw CFCryptoOperationFailed(thing = "retrieve private key attributes", osStatus = status)
                }
            }
            throw CFCryptoOperationFailed(thing = "retrieve private key attributes", osStatus = errSecItemNotFound)
        }
    }

    /**
     * [UnlockFailed] for a failed or dismissed unlock, unless the calling coroutine was cancelled: then the prompt was
     * dismissed by [dismissingPromptOnCancellation], and this throws `CancellationException` instead.
     */
    private suspend fun unlockFailed(message: String?, cause: Throwable): UnlockFailed {
        currentCoroutineContext().ensureActive()
        return UnlockFailed(message, cause)
    }

    /**
     * Runs [block], a native operation that may prompt for unlock, and maps a cancelled or failed unlock to
     * [UnlockFailed] (see [unlockFailed]): from the Secure Enclave as an [LAErrorDomain] error, from the Keychain as an
     * `OSStatus`. Signing, key agreement and [trySetupUninterruptedSigning] all go through it.
     */
    internal suspend fun <T> mappingUnlockFailures(block: suspend () -> T): T = try {
        block()
    } catch (x: CoreFoundationException) { /* secure enclave failure */
        if (x.nsError.domain == LAErrorDomain) when (x.nsError.code) {
            LAErrorUserCancel, LAErrorAuthenticationFailed, LAErrorBiometryLockout -> throw unlockFailed(x.nsError.localizedDescription, x)
            else -> throw x
        } else throw x
    } catch (x: CFCryptoOperationFailed) { /* keychain failure */
        when (x.osStatus) {
            errSecUserCanceled, errSecAuthFailed -> throw unlockFailed(x.message, x)
            else -> throw x
        }
    }

    /**
     * Runs [block] so that cancelling the calling coroutine dismisses an unlock prompt that [block] shows.
     *
     * A watcher child coroutine is cancelled as soon as the caller is, which happens while [block] is still blocked
     * in the native call. It invalidates the fresh [LAContext] registered through [trackPrompt], which makes the native
     * call fail, and evicts that context from the reuse cache so that no later operation picks up an invalidated one.
     */
    internal suspend fun <T> dismissingPromptOnCancellation(block: suspend () -> T): T {
        if (!needsAuthentication) return block()
        val pending = PendingUnlock()
        return coroutineScope {
            val watcher = launch(start = CoroutineStart.UNDISPATCHED) {
                try {
                    awaitCancellation()
                } finally {
                    pending.context?.let { ctx ->
                        if (LAContextStorage.successfulAuthentication?.authnContext === ctx)
                            LAContextStorage.successfulAuthentication = null
                        ctx.invalidate()
                    }
                }
            }
            try {
                withContext(pending) { block() }
            } finally {
                pending.context = null
                watcher.cancel()
            }
        }
    }

    /**
     * Selects the [LAContext] for an operation: `null` if the key needs no unlock, a still-valid previously
     * authenticated context, or a fresh one carrying the configured prompt.
     * The second component is `true` if a successful use of the context must be recorded for later reuse.
     */
    private fun selectUnlockContext(signingConfig: IosSignerSigningConfiguration): Pair<LAContext?, Boolean> {
        if (!metadata.needsUnlock) return Pair(null, false)
        val previousAuthn = (if (metadata.unlockTimeout != Duration.ZERO) LAContextStorage.successfulAuthentication else null)
            ?.takeIf { it.authnTime.elapsedNow() < metadata.unlockTimeout }
        val ctx = previousAuthn?.authnContext
            ?: LAContext().apply { touchIDAuthenticationAllowableReuseDuration = min(10.0, metadata.unlockTimeout.inWholeSeconds.toDouble()) }
        ctx.apply {
            val stack = DSL.ConfigStack(signingConfig.unlockPrompt.v, signerConfig.unlockPrompt.v)
            localizedReason = stack.getProperty(
                UnlockPromptConfiguration::_message,
                default = UnlockPromptConfiguration.defaultMessage)
            localizedCancelTitle = stack.getProperty(
                UnlockPromptConfiguration::_cancelText,
                default = UnlockPromptConfiguration.defaultCancelText)
        }
        return Pair(ctx, previousAuthn == null)
    }

    private fun recordSuccessfulAuthentication(ctx: LAContext) {
        LAContextStorage.successfulAuthentication = LAContextStorage.SuccessfulAuthentication(
            authnContext = ctx, authnTime = TimeSource.Monotonic.markNow())
        Napier.v { "Successfully recorded LAContext for future re-use" }
    }

    /**
     * Runs a native operation of a non-SecKey key (see [IosKeychainOperationsProvider.generateOpaqueKey]) under
     * Supreme's unlock policy. [block] receives the [LAContext] it must use for the native operation
     * (`null` if the key needs no unlock). Authentication is recorded for reuse only once [block] returns normally,
     * so [block] must only return after the native key has actually been used.
     * Throw [UnlockFailed] for cancelled or failed user authentication.
     */
    @SignumInternals
    protected suspend fun <T> withUnlockContext(
        signingConfig: IosSignerSigningConfiguration,
        block: suspend (LAContext?) -> T
    ): T = withContext(dispatcher) {
        val (ctx, recordable) = selectUnlockContext(signingConfig)
        trackPrompt(ctx, recordable)
        block(ctx).also { if (recordable && ctx != null) recordSuccessfulAuthentication(ctx) }
    }

    /** Loads the key bytes returned by [IosKeychainOperationsProvider.generateOpaqueKey] for this signer's alias. */
    @SignumInternals
    protected suspend fun loadOpaqueKeyBlob(): ByteArray = withContext(dispatcher) {
        IosKeychainProvider.getOpaqueRecord(alias, withKeyBlob = true)?.keyBlob
            ?: throw CFCryptoOperationFailed(thing = "retrieve opaque key", osStatus = errSecItemNotFound)
    }

    /** The native key type of a Keychain SecKey signer; fails for opaque (non-SecKey) signers. */
    private fun requireSecKeyType(): CFStringRef = secKeyType ?: throw UnsupportedCryptoException(
        "Signer for alias $alias holds an opaque (non-SecKey) key; it must override signNative and must not use the " +
            "Keychain SecKey path")

    protected interface PrivateKeyManager { suspend fun get(operation: Long?, algorithm: SecKeyAlgorithm?, signingConfig: IosSignerSigningConfiguration): OwnedCFValue<SecKeyRef> }
    @SignumInternals
    /** For InternalsAccessor ONLY!!! */
    internal val DONOTUSEsecKeyRef get() = runBlocking { privateKeyManager.get(null, null, IosSignerSigningConfiguration()) }
    protected val privateKeyManager = object : PrivateKeyManager {
        private var storedKey: OwnedCFValue<SecKeyRef>? = null
        override suspend fun get(operation: Long?, algorithm: SecKeyAlgorithm?, signingConfig: IosSignerSigningConfiguration) = withContext(dispatcher) {
            Napier.v { "Private Key access for alias $alias requested (needs unlock? ${metadata.needsUnlock}; timeout? ${metadata.unlockTimeout})" }

            /* the LAContext (potentially old if the timeout permits) to use, and whether it is new and will prompt */
            val (ctx, recordable) = selectUnlockContext(signingConfig)
            trackPrompt(ctx, recordable)
            if (ctx != null && !recordable) {
                // if we are allowed to reuse the key, and we have the key, then reuse the key
                storedKey?.let {
                    Napier.v { "Re-using cached private key reference for alias $alias" }
                    return@withContext it
                }
            }

            // ok, we need to get the key from the keychain
            // try the new bundle-id-free tag first, then fall back to the legacy bundle-id-scoped tag
            val keyType = requireSecKeyType()
            val newPrivateKey: OwnedCFValue<SecKeyRef> = memScoped {
                for (tag in KeychainTags.PRIVATE_KEY_LOOKUP) {
                    val newPrivateKeyVar = alloc<SecKeyRefVar>()
                    val query = createCFDictionary {
                        kSecClass mapsTo kSecClassKey
                        kSecAttrKeyClass mapsTo kSecAttrKeyClassPrivate
                        kSecAttrApplicationLabel mapsTo alias
                        kSecAttrApplicationTag mapsTo tag
                        kSecAttrKeyType mapsTo keyType
                        kSecMatchLimit mapsTo kSecMatchLimitOne
                        kSecReturnRef mapsTo true

                        if (ctx != null) {
                            kSecUseAuthenticationContext mapsTo ctx
                            kSecUseAuthenticationUI mapsTo kSecUseAuthenticationUIAllow
                        } else {
                            kSecUseAuthenticationUI mapsTo kSecUseAuthenticationUIFail
                        }
                    }
                    when (val status = SecItemCopyMatching(query, newPrivateKeyVar.ptr.reinterpret())) {
                        errSecSuccess -> return@memScoped newPrivateKeyVar.value?.adopt()
                            ?: throw IllegalStateException("SecItemCopyMatching returned success, but no key")
                        errSecItemNotFound -> {/* try the next tag */}
                        else -> throw CFCryptoOperationFailed(thing = "retrieve private key", osStatus = status)
                    }
                }
                throw CFCryptoOperationFailed(thing = "retrieve private key", osStatus = errSecItemNotFound)
            }
            if (operation != null && algorithm != null) {
                if (!SecKeyIsAlgorithmSupported(newPrivateKey.value, operation, algorithm)) {
                    throw UnsupportedCryptoException("Requested operation is not supported by this key")
                }
            }

            if (recordable && (ctx != null)) {
                Napier.v { "Going to record successful LAContext after retrieving key $alias" }
                // record the successful unlock timestamp and LAContext for reuse
                // produce a dummy signature to ensure that the unlock has succeeded; this is required by secure enclave keys, which do not prompt for unlock until signing time
                val (probeAlgorithm, probeInput) =
                    secKeySigningInput(signatureAlgorithm, publicKey, SignatureInput(byteArrayOf(0x0)))
                corecall { SecKeyCreateSignature(newPrivateKey.value, probeAlgorithm,
                    probeInput.giveToCF(), error)?.let(::CFRelease) }

                // if we have reached this point, the unlock operation has definitively succeeded
                recordSuccessfulAuthentication(ctx)
            }
            if (!needsAuthenticationForEveryUse) {
                storedKey = newPrivateKey
            }
            return@withContext newPrivateKey
        }
    }

    /**
     * Authenticates ahead of time for keys with a reuse timeout. For Keychain SecKeys, this unlocks the SecKey.
     * For opaque keys (see [IosKeychainOperationsProvider.generateOpaqueKey]), this runs [preAuthenticateOpaque]
     * under Supreme's unlock policy; signers of opaque keys may override either function.
     */
    override suspend fun trySetupUninterruptedSigning(configure: DSLConfigureFn<IosSignerSigningConfiguration>) {
        if (needsAuthentication && !needsAuthenticationForEveryUse) dismissingPromptOnCancellation { mappingUnlockFailures {
            val config = DSL.resolve(::IosSignerSigningConfiguration, configure)
            if (secKeyType == null) {
                withUnlockContext(config) { ctx -> if (ctx != null) preAuthenticateOpaque(ctx) }
            } else {
                val _ = privateKeyManager.get(null, null, config)
            }
        } }
    }

    /**
     * Ahead-of-time authentication hook for opaque (non-SecKey) keys, called by [trySetupUninterruptedSigning]
     * inside [withUnlockContext] with the context that subsequent native operations will receive.
     * The default evaluates the device-owner authentication policy on [context], which allows the native key to reuse
     * it within the configured timeout. Override it to perform an authenticated native operation instead
     * (e.g. if the key requires a factor this policy does not cover). Throw [UnlockFailed] if authentication fails.
     */
    @SignumInternals
    protected open suspend fun preAuthenticateOpaque(context: LAContext) {
        val failure = suspendCancellableCoroutine { cont ->
            cont.invokeOnCancellation { context.invalidate() }
            val reason = context.localizedReason.takeUnless { it.isNullOrEmpty() } ?: UnlockPromptConfiguration.defaultMessage
            context.evaluatePolicy(LAPolicyDeviceOwnerAuthentication, reason) { success, error ->
                cont.resumeWith(Result.success(if (success) null else error))
            }
        }
        if (failure != null) throw UnlockFailed(failure.localizedDescription)
    }

    /** Parses the native signature bytes into the algorithm's [Signature] type. */
    protected abstract fun bytesToSignature(sigBytes: ByteArray): Signature

    /**
     * Produces the native signature bytes passed to [bytesToSignature]. The default signs with the Keychain SecKey.
     * Signers of opaque keys override this, perform the native operation inside [withUnlockContext], and verify
     * that the native key matches [publicKey] before returning a signature.
     */
    @SignumInternals
    protected open suspend fun signNative(data: SignatureInput, signingConfig: IosSignerSigningConfiguration): ByteArray {
        val (algorithm, plaintext) = secKeySigningInput(signatureAlgorithm, publicKey, data)
        val key = privateKeyManager.get(kSecKeyOperationTypeSign, algorithm, signingConfig).value
        return corecall {
            SecKeyCreateSignature(key, algorithm, plaintext.giveToCF(), error)
        }.takeFromCF<NSData>().toByteArray()
    }

    override suspend fun sign(data: SignatureInput, configure: DSLConfigureFn<IosSignerSigningConfiguration>): SignatureResult<*> =
    dismissingPromptOnCancellation { SignatureResult.make {
        require(data.format == null) { "Pre-hashed data is unsupported on iOS" }
        require(metadata.allowSigning) { "Signing key purpose not set! Signing disallowed!" }
        val signingConfig = DSL.resolve(::IosSignerSigningConfiguration, configure)
        val signatureBytes = mappingUnlockFailures { signNative(data, signingConfig) }
        return@make bytesToSignature(signatureBytes)
    } }

    class ECDSA internal constructor
        (alias: String, override val publicKey: EcdsaPublicKey, metadata: IosKeyMetadata, config: IosSignerConfiguration)
        : IosSigner(alias, metadata, config),
            PlatformSigningProviderSigner.ECDSA<IosSignerSigningConfiguration, IosHomebrewAttestation>
    {
        override val secKeyType get() = kSecAttrKeyTypeEC
        override suspend fun isSecureEnclaveBacked() = isSecKeySecureEnclaveBacked()
        override val signatureAlgorithm: EcdsaAlgorithm
        init {
            val algMetadata = Json.decodeFromJsonElement<IosKeyAlgSpecificMetadata.ECDSA>(metadata.algSpecific!!)
            signatureAlgorithm = when (
                val digest = resolveOption("digest", algMetadata.supportedDigests, config.ec.v.digestSpecified, { config.ec.v.digest })
            ){
                // null: digest-less ECDSA, signed through the pre-hashed algorithm of the curve's native digest
                null, Digest.SHA256, Digest.SHA384, Digest.SHA512 -> EcdsaAlgorithm(digest, publicKey.curve)
                else -> throw UnsupportedCryptoException("ECDSA with $digest is not supported on iOS")
            }
        }
        override fun bytesToSignature(sigBytes: ByteArray) =
            EcdsaSignature.fromAsn1(X509SignatureValue(sigBytes)).withCurve(publicKey.curve)

        override suspend fun keyAgreement(
            publicValue: KeyAgreementPublicValue.ECDH,
            configure: DSLConfigureFn<IosSignerSigningConfiguration>
        ): ByteArray {
            val peer = publicValue.asPublicKey()
            if (!peer.curve.isBuiltIn) throw UnsupportedCryptoException("iOS Keychain ECDH does not support curve ${peer.curve.name}")
            require(peer.curve === publicKey.curve) { "ECDH peer curve ${peer.curve.name} does not match local curve ${publicKey.curve.name}" }
            require(metadata.allowKeyAgreement) { "Key agreement purpose not set! Key agreement disallowed!" }
            val config = DSL.resolve(::IosSignerSigningConfiguration, configure)
            return dismissingPromptOnCancellation { mappingUnlockFailures { keyAgreementNative(peer, config) } }
        }

        private suspend fun keyAgreementNative(peer: EcdsaPublicKey, config: IosSignerSigningConfiguration): ByteArray {
            val key = privateKeyManager.get(kSecKeyOperationTypeKeyExchange, kSecKeyAlgorithmECDHKeyExchangeStandard, config).value
            return corecall {
                SecKeyCopyKeyExchangeResult(
                    key,
                    kSecKeyAlgorithmECDHKeyExchangeStandard,
                    peer.toSecKey().value,
                    parameters = null,
                    error
                )
            }.takeFromCF<NSData>().toByteArray()
        }
    }

    class RSA internal constructor
        (alias: String, override val publicKey: RsaPublicKey, metadata: IosKeyMetadata, config: IosSignerConfiguration)
        : IosSigner(alias, metadata, config), at.asitplus.signum.indispensable.sign.RSASigner
    {
        override val secKeyType get() = kSecAttrKeyTypeRSA
        override suspend fun isSecureEnclaveBacked() = isSecKeySecureEnclaveBacked()
        override val signatureAlgorithm: RsaAlgorithm
        init {
            val algMetadata = Json.decodeFromJsonElement<IosKeyAlgSpecificMetadata.RSA>(metadata.algSpecific!!)

            signatureAlgorithm = RsaAlgorithm(
                digest = resolveOption("digest", algMetadata.supportedDigests, config.rsa.v.digestSpecified, { config.rsa.v.digest }),
                padding = resolveOption("padding", algMetadata.supportedPaddings, config.rsa.v.paddingSpecified, { config.rsa.v.padding })
            )
        }
        override fun bytesToSignature(sigBytes: ByteArray) =
            RsaSignature.fromAsn1(X509SignatureValue(sigBytes))
    }

}

/** Algorithm-specific key metadata that [IosKeychainProvider] persists with a key, to restore the supported digests and paddings of its signer. */
interface IosKeyAlgSpecificMetadata {
    @Serializable
    @SerialName("ecdsa")
    data class ECDSA(
        val supportedDigests: Set<@Serializable(with = WellKnownDigest.Serializer::class) WellKnownDigest?>
    ) : IosKeyAlgSpecificMetadata

    @Serializable
    @SerialName("rsa")
    data class RSA(
        val supportedDigests: Set<@Serializable(with = WellKnownDigest.Serializer::class) WellKnownDigest>,
        val supportedPaddings: Set<RSAPadding>
    ): IosKeyAlgSpecificMetadata
}

/**
 * Metadata that [IosKeychainProvider] persists with each key and restores when the key is loaded.
 * The persisted format is part of existing Keychain items; note the serial name of [allowDecryption].
 *
 * @property attestation the attestation obtained when the key was created, if any
 * @property rawUnlockTimeout the reuse window for user authentication, or `null` if the key needs no unlock
 */
@Serializable
data class IosKeyMetadata(
    val attestation: IosHomebrewAttestation?,
    val rawUnlockTimeout: Duration?,
    val algSpecific: JsonElement?,
    val allowSigning: Boolean = true,
    val allowKeyAgreement: Boolean = false,
    @SerialName("allowEncryption") // for compatibility reasons
    val allowDecryption: Boolean = false,
) {
    val needsUnlock inline get() = (rawUnlockTimeout != null)
    val unlockTimeout inline get() = rawUnlockTimeout ?: Duration.INFINITE
}

// @Service
/**
 * Extension point of the [IosKeychainProvider]: decides how keys are generated in the Keychain and which [IosSigner]
 * wraps a stored key. A null result or a non-fatal exception lets the next provider try. Clean up any side
 * effects before declining.
 */
interface IosKeychainOperationsProvider {
    /** The algorithm-specific parts of the attribute dictionaries passed to [SecKeyGeneratePair]. */
    interface OperationsBundle {
        fun CFDictionaryInitScope.initTopLevelDictionary()
        fun CFDictionaryInitScope.initPrivateKeyDictionary()
        fun GetAlgSpecificMetadata(): JsonElement?

        /**
         * The purposes the key may be used for. Supreme persists them with the key and enforces them itself; they are
         * not passed to the Keychain, so do not add `kSecAttrCan*` attributes to the dictionaries: earlier releases never sent
         * them, and Secure Enclave key generation has been seen to fail with `errSecParam` since they were added.
         */
        fun GetKeyPurposes(): IosKeyPurposes
    }

    /**
     * This is the extension point you likely want to override.
     * Check whether [config] is an algorithm you support. If it is, return an appropriate [OperationsBundle] that will
     * be used by [makeKeyAttributes]'s default implementation.
     *
     * This function is only called by [makeKeyAttributes]'s default implementation.
     * If you override [makeKeyAttributes], you can dummy this function out.
     */
    suspend fun getOperationsBundle(config: IosSigningKeyConfiguration): OperationsBundle?

    /**
     * **You likely do not want to override this. Override [getOperationsBundle] instead.**
     * Provides (almost) full control over the dictionary passed to [SecKeyGeneratePair].
     * The [IosKeychainProvider] integrates the following after the fact:
     * - kSecAttrTokenID (to enable secure enclave)
     * - kSecAttrAccessControl (to enable access control)
     * - kSecAttrAccessible of the public key (the availability configured for the private key)
     */
    context (scope: MemScope)
    suspend fun makeKeyAttributes(alias: String, config: IosSigningKeyConfiguration): IosKeyAttributes? {
        val bundle = getOperationsBundle(config) ?: return null
        return createCFDictionary {
            kSecAttrTokenID mapsTo "placeholder" // will be set in generate()
            with (bundle) { initTopLevelDictionary() }
            kSecPrivateKeyAttrs mapsTo createCFDictionary {
                kSecAttrApplicationLabel mapsTo alias
                kSecAttrIsPermanent mapsTo true
                kSecAttrApplicationTag mapsTo KeychainTags.PRIVATE_KEYS
                kSecAttrAccessControl mapsTo "placeholder" // populated in generate()
                with (bundle) { initPrivateKeyDictionary() }
            }
            kSecPublicKeyAttrs mapsTo cfDictionaryOf(
                kSecAttrApplicationLabel to alias,
                kSecAttrIsPermanent to true,
                kSecAttrApplicationTag to KeychainTags.PUBLIC_KEYS
            )
        }.let { IosKeyAttributes(it, bundle.GetAlgSpecificMetadata(), bundle.GetKeyPurposes()) }
    }

    /**
     * Generates a key that does not live in the Keychain as a SecKey, such as a CryptoKit Secure Enclave key.
     * Return null for unsupported configurations. Undo any side effects before returning null or throwing.
     *
     * [accessControl] reflects the requested protection and availability. It includes
     * `kSecAccessControlPrivateKeyUsage` unless secure hardware backing is `DISCOURAGED`; reject backings you cannot
     * honour. It is owned by Supreme and only valid during this call.
     *
     * Supreme stores [IosOpaqueKey.keyBlob] and [IosOpaqueKey.publicKey] under the alias, runs attestation, and
     * creates the signer through [makeIosSigner]. That signer overrides [IosSigner.signNative] and reads its key bytes
     * through [IosSigner.loadOpaqueKeyBlob].
     */
    @SignumInternals
    suspend fun generateOpaqueKey(alias: String, config: IosSigningKeyConfiguration, accessControl: SecAccessControlRef): IosOpaqueKey? = null

    /**
     * Constructs an [IosSigner] for the key stored under [alias], or returns `null` to decline.
     * Implementations likely only need to determine the signature algorithm and implement the matching signer type;
     * [metadata] is the metadata persisted with the key.
     */
    suspend fun makeIosSigner(alias: String, publicKey: PublicKey, metadata: IosKeyMetadata, config: IosSignerConfiguration): IosSigner?
}

/** A key generated by [IosKeychainOperationsProvider.generateOpaqueKey]. */
class IosOpaqueKey(
    /** The public key of the generated key. */
    val publicKey: PublicKey,
    /** Provider-specific bytes restoring the native key (e.g. CryptoKit's `dataRepresentation`). */
    val keyBlob: ByteArray,
    /** Whether the key is backed by the Secure Enclave. */
    val usedSecureEnclave: Boolean,
    /** Algorithm-specific metadata to persist with the key. */
    val algSpecific: JsonElement?,
    /** Whether the key may be used for signing. */
    val allowSigning: Boolean = true,
    /** Whether the key may be used for key agreement. */
    val allowKeyAgreement: Boolean = false,
    /** Whether the key may be used for decryption. */
    val allowDecryption: Boolean = false,
)

/**
 * The purposes of a key generated through an [IosKeychainOperationsProvider.OperationsBundle].
 * Supreme persists them with the key and enforces them in software, as the Keychain is not told about them.
 */
data class IosKeyPurposes(
    /** Whether the key may be used for signing. */
    val signing: Boolean = true,
    /** Whether the key may be used for key agreement. */
    val keyAgreement: Boolean = false,
    /** Whether the key may be used for decryption. */
    val decryption: Boolean = false,
)

/** The result of [IosKeychainOperationsProvider.makeKeyAttributes]. */
class IosKeyAttributes(
    /** The dictionary passed to [SecKeyGeneratePair]. */
    val dictionary: CFMutableDictionaryRef,
    /** Algorithm-specific metadata to persist with the key. */
    val algSpecificMetadata: JsonElement?,
    /** The purposes to persist with the key and enforce. */
    val purposes: IosKeyPurposes,
)

/** Built-in [IosKeychainOperationsProvider]: handles EC keys on built-in curves and RSA keys as SecKeys. */
object SupremeIosKeychainOperationsProvider: IosKeychainOperationsProvider {
    /** The key's metadata can only record built-in digests, so a key for any other digest must not be created. */
    private fun requireWellKnown(digest: Digest): WellKnownDigest = digest as? WellKnownDigest
        ?: throw UnsupportedCryptoException("The iOS Keychain supports the built-in digests only, not ${digest.name}")

    private class ECDSAOps(val config: PlatformSigningKeyConfigurationBase.ECConfiguration) : IosKeychainOperationsProvider.OperationsBundle {
        // null (digest-less ECDSA) is kept: the signer restores it from this set
        private val digests = config.digests.mapTo(mutableSetOf()) { it?.let(::requireWellKnown) }

        override fun CFDictionaryInitScope.initTopLevelDictionary() {
            kSecAttrKeyType mapsTo kSecAttrKeyTypeEC
            kSecAttrKeySizeInBits mapsTo config.curve.requireBuiltIn().coordinateLength.bits.toInt()
        }

        override fun CFDictionaryInitScope.initPrivateKeyDictionary() {}

        override fun GetKeyPurposes() = IosKeyPurposes(
            signing = config.purposes.v.signing,
            keyAgreement = config.purposes.v.keyAgreement,
        )

        override fun GetAlgSpecificMetadata() =
            Json.encodeToJsonElement(IosKeyAlgSpecificMetadata.ECDSA(digests))
    }

    private class RSAOps(val config: PlatformSigningKeyConfigurationBase.RSAConfiguration) : IosKeychainOperationsProvider.OperationsBundle {
        private val digests = config.digests.mapTo(mutableSetOf(), ::requireWellKnown)

        override fun CFDictionaryInitScope.initTopLevelDictionary() {
            kSecAttrKeyType mapsTo kSecAttrKeyTypeRSA
            kSecAttrKeySizeInBits mapsTo config.bits
        }

        override fun CFDictionaryInitScope.initPrivateKeyDictionary() {}

        override fun GetKeyPurposes() = IosKeyPurposes(
            signing = config.purposes.v.signing,
            decryption = config.purposes.v.decrypting,
        )

        override fun GetAlgSpecificMetadata() =
            Json.encodeToJsonElement(IosKeyAlgSpecificMetadata.RSA(digests, config.paddings))
    }

    override suspend fun getOperationsBundle(config: IosSigningKeyConfiguration): IosKeychainOperationsProvider.OperationsBundle? =
        when (val algSpecific = DSL.options(config.ec, config.rsa)) {
            is PlatformSigningKeyConfigurationBase.ECConfiguration -> if (algSpecific.curve.isBuiltIn) ECDSAOps(algSpecific) else null
            is PlatformSigningKeyConfigurationBase.RSAConfiguration -> RSAOps(algSpecific)
            else -> null
        }

    override suspend fun makeIosSigner(alias: String, publicKey: PublicKey, metadata: IosKeyMetadata, config: IosSignerConfiguration): IosSigner? {
        // Built-in metadata has a supportedDigests field. Opaque providers own their metadata format.
        if ((metadata.algSpecific as? JsonObject)?.containsKey("supportedDigests") != true) return null
        return when (publicKey) {
            is EcdsaPublicKey -> if (publicKey.curve.isBuiltIn) IosSigner.ECDSA(alias, publicKey, metadata, config) else null
            is RsaPublicKey -> IosSigner.RSA(alias, publicKey, metadata, config)
            else -> null
        }
    }
}

/**
 * Signing provider backed by the iOS Keychain.
 *
 * RSA-PSS supports only MGF1 using the signature digest, a salt length equal to the digest output length, and trailer
 * field `1`, as required by the iOS Security framework.
 */
/**
 * Signing provider backed by the iOS Keychain. Keys are generated in the Secure Enclave if requested and available
 * (see [IosSecureEnclaveConfiguration]; by default, the Secure Enclave is not used).
 *
 * New keys are tagged without the bundle identifier, so that they can be shared across app extensions. Keys created by
 * Supreme before 0.14.0 carry bundle-id-scoped tags; they are still found by [getSignerForKey] and
 * [createSigningKey] (as duplicates), and removed by [deleteSigningKey].
 * If [createSigningKey] fails, the Keychain items created so far are removed again.
 *
 * The public key and the metadata stored with it get the [availability][IosSecureEnclaveConfiguration.availability]
 * configured for the private key, so that signers can be retrieved whenever the private key is usable. Keys created
 * by Supreme 0.x have public keys that are only available while the device is unlocked, so their signers
 * cannot be retrieved while the device is locked. Re-create such keys.
 */
@OptIn(ExperimentalForeignApi::class, SignumInternals::class)
object IosKeychainProvider: PlatformSigningProviderI<IosSigner, IosSignerConfiguration, IosSigningKeyConfiguration> {
    private val aliasMutationMutex = Mutex()

    /**
     * Whether [alias] is taken by a SecKey (current or legacy tag) or an opaque key.
     *
     * Note: this check-then-create is only serialized within this process ([aliasMutationMutex]). The Keychain may be
     * shared with other processes (app extensions, apps in the same access group). There, concurrent creation of the
     * same alias can succeed both as a SecKey (`kSecClassKey`) and as an opaque record (`kSecClassGenericPassword`),
     * since the two item classes do not collide. Lookup then prefers the SecKey, while deletion removes both.
     * Concurrent SecKey-vs-SecKey creation is rejected by the Keychain itself (`errSecDuplicateItem`).
     */
    private fun hasSecKeyAlias(alias: String): Boolean = memScoped {
        if (getPublicKey(alias) != null) return@memScoped true
        for (tag in KeychainTags.PRIVATE_KEY_LOOKUP) {
            val result = alloc<CFTypeRefVar>()
            when (val status = SecItemCopyMatching(createCFDictionary {
                kSecClass mapsTo kSecClassKey
                kSecAttrKeyClass mapsTo kSecAttrKeyClassPrivate
                kSecAttrApplicationLabel mapsTo alias
                kSecAttrApplicationTag mapsTo tag
                kSecReturnAttributes mapsTo true
                kSecMatchLimit mapsTo kSecMatchLimitOne
            }, result.ptr)) {
                errSecSuccess -> { result.value?.let { CFRelease(it) }; return@memScoped true }
                errSecItemNotFound -> {/* try the next tag */}
                else -> throw CFCryptoOperationFailed("check private key alias", status)
            }
        }
        getOpaqueRecord(alias, withKeyBlob = false) != null
    }

    /** A Keychain item created during [createSigningKey], to be removed if creation fails. */
    private sealed interface CreatedItem {
        fun delete()

        /**
         * A generated SecKey, identified by its attributes. [createSigningKey] verified that no SecKey with this alias
         * existed (under any tag) beforehand, so these attributes identify exactly the generated item. This needs no
         * lookup after generation, so it can be registered before anything else can fail. (Deleting by the SecKeyRef
         * returned from SecKeyGeneratePair does not remove the persisted item.)
         */
        class Key(private val alias: String, private val keyClass: CFStringRef?, private val tag: String) : CreatedItem {
            override fun delete() = memScoped {
                val status = SecItemDelete(createCFDictionary {
                    kSecClass mapsTo kSecClassKey
                    kSecAttrKeyClass mapsTo keyClass
                    kSecAttrApplicationLabel mapsTo alias
                    kSecAttrApplicationTag mapsTo tag
                })
                if (status != errSecSuccess && status != errSecItemNotFound)
                    throw CFCryptoOperationFailed("rollback generated SecKey", status)
            }
        }

        /** An item identified by its persistent reference. */
        class Persistent(private val reference: NSData) : CreatedItem {
            override fun delete() = memScoped {
                val status = SecItemDelete(createCFDictionary { kSecValuePersistentRef mapsTo reference })
                if (status != errSecSuccess && status != errSecItemNotFound)
                    throw CFCryptoOperationFailed("rollback created Keychain item", status)
            }
        }
    }

    private fun IosSecureEnclaveConfiguration.accessibility() = when (availability) {
        IosSecureEnclaveConfiguration.Availability.ALWAYS -> if (allowBackup) kSecAttrAccessibleAlways else kSecAttrAccessibleAlwaysThisDeviceOnly
        IosSecureEnclaveConfiguration.Availability.AFTER_FIRST_UNLOCK -> if (allowBackup) kSecAttrAccessibleAfterFirstUnlock else kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        IosSecureEnclaveConfiguration.Availability.WHILE_UNLOCKED -> if (allowBackup) kSecAttrAccessibleWhenUnlocked else kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    }

    context (scope: MemScope)
    private fun createAccessControl(config: IosSigningKeyConfiguration, useSecureEnclave: Boolean): SecAccessControlRef {
        val factors = config.hardware.v.protection.v?.factors?.v
        return corecall {
            SecAccessControlCreateWithFlags(
                null, config.hardware.v.accessibility(),
                when {
                    (factors == null) -> 0uL
                    (factors.biometry && factors.deviceLock) -> kSecAccessControlUserPresence
                    factors.biometry -> if (factors.biometryWithNewFactors) kSecAccessControlBiometryAny else kSecAccessControlBiometryCurrentSet
                    factors.deviceLock -> kSecAccessControlDevicePasscode
                    else -> 0uL
                }.let {
                    if (useSecureEnclave) (it or kSecAccessControlPrivateKeyUsage) else it
                }, error)
        }.also { scope.defer { CFRelease(it) } }
    }

    internal class OpaqueRecord(val spki: ByteArray, val metadata: String, val keyBlob: ByteArray?)

    context (scope: DeferScope)
    private fun opaqueRecordQuery(alias: String) = cfDictionaryOf(
        kSecClass to kSecClassGenericPassword,
        kSecAttrService to KeychainTags.OPAQUE_KEYS,
        kSecAttrAccount to alias)

    internal fun getOpaqueRecord(alias: String, withKeyBlob: Boolean): OpaqueRecord? = memScoped {
        val result = alloc<CFDictionaryRefVar>()
        val query = opaqueRecordQuery(alias).also {
            it[kSecReturnAttributes] = true
            if (withKeyBlob) it[kSecReturnData] = true
        }
        when (val status = SecItemCopyMatching(query, result.ptr.reinterpret())) {
            errSecSuccess -> {}
            errSecItemNotFound -> return null
            else -> throw CFCryptoOperationFailed(thing = "retrieve opaque key", osStatus = status)
        }
        val dict = result.value!!.also { defer { CFRelease(it) } }
        OpaqueRecord(
            spki = dict.getAndTake<NSData>(kSecAttrGeneric).toByteArray(),
            metadata = dict.getAndTake<String>(kSecAttrLabel),
            keyBlob = if (withKeyBlob) dict.getAndTake<NSData>(kSecValueData).toByteArray() else null)
    }

    /** Stores an opaque key with its metadata; returns the persistent reference for rollback. */
    private fun storeOpaqueRecord(alias: String, key: IosOpaqueKey, metadata: IosKeyMetadata, config: IosSigningKeyConfiguration): NSData = memScoped {
        val result = alloc<CFTypeRefVar>()
        val status = SecItemAdd(opaqueRecordQuery(alias).also {
            it[kSecAttrAccessible] = config.hardware.v.accessibility()
            it[kSecAttrGeneric] = key.publicKey.asn1.toDer().toNSData()
            it[kSecAttrLabel] = Json.encodeToString(metadata)
            it[kSecValueData] = key.keyBlob.toNSData()
            it[kSecReturnPersistentRef] = true
        }, result.ptr)
        if (status != errSecSuccess) throw CFCryptoOperationFailed(thing = "store opaque key", osStatus = status)
        result.value.takeFromCF<NSData>()
    }


    context (scope: MemScope)
    private fun getPublicKey(alias: String): OwnedCFValue<SecKeyRef>? {
        // try the new bundle-id-free tag first, then fall back to the legacy bundle-id-scoped tag
        for (tag in KeychainTags.PUBLIC_KEY_LOOKUP) {
            val it = scope.alloc<SecKeyRefVar>()
            val query = createCFDictionary {
                kSecClass mapsTo kSecClassKey
                kSecAttrKeyClass mapsTo kSecAttrKeyClassPublic
                kSecAttrApplicationLabel mapsTo alias
                kSecAttrApplicationTag mapsTo tag
                kSecReturnRef mapsTo true
            }
            when (val status = SecItemCopyMatching(query, it.ptr.reinterpret())) {
                errSecSuccess -> { require (it.value != null); return it.value!!.adopt() }
                errSecItemNotFound -> {/* try the next tag */}
                else -> throw CFCryptoOperationFailed(thing = "retrieve public key", osStatus = status)
            }
        }
        return null
    }

    /** Stores metadata on the freshly created public key. */
    private fun storeKeyMetadata(alias: String, metadata: IosKeyMetadata) = memScoped {
        val status = SecItemUpdate(
            cfDictionaryOf(
                kSecClass to kSecClassKey,
                kSecAttrKeyClass to kSecAttrKeyClassPublic,
                kSecAttrApplicationLabel to alias,
                kSecAttrApplicationTag to KeychainTags.PUBLIC_KEYS
            ),
            cfDictionaryOf(
                kSecAttrLabel to Json.encodeToString(metadata)
            ))
        if (status != errSecSuccess) {
            throw CFCryptoOperationFailed(thing = "store key metadata", osStatus = status)
        }
    }

    private fun getKeyMetadata(alias: String): IosKeyMetadata = memScoped {
        // same tag order as getPublicKey, so the metadata belongs to the public key that was found
        for (tag in KeychainTags.PUBLIC_KEY_LOOKUP) {
            val dict = alloc<CFDictionaryRefVar>()
            val query = createCFDictionary {
                kSecClass mapsTo kSecClassKey
                kSecAttrKeyClass mapsTo kSecAttrKeyClassPublic
                kSecAttrApplicationLabel mapsTo alias
                kSecAttrApplicationTag mapsTo tag
                kSecReturnAttributes mapsTo true
            }
            when (val status = SecItemCopyMatching(query, dict.ptr.reinterpret())) {
                errSecSuccess -> return@memScoped dict.value!!.getAndTake<String>(kSecAttrLabel)
                    .let { Json.decodeFromString<IosKeyMetadata>(it) }
                    .also { _ -> CFRelease(dict.value) }
                errSecItemNotFound -> {/* try the next tag */}
                else -> throw CFCryptoOperationFailed(thing = "retrieve key metadata", osStatus = status)
            }
        }
        throw CFCryptoOperationFailed(thing = "retrieve key metadata", osStatus = errSecItemNotFound)
    }

    private suspend fun getSignerInternal(alias: String, publicKey: PublicKey, metadata: IosKeyMetadata, config: IosSignerConfiguration): IosSigner =
        ServiceLoader.load<IosKeychainOperationsProvider>()
            .get(publicKey) { makeIosSigner(alias, it, metadata, config) }

    override suspend fun createSigningKey(
        alias: String,
        configure: DSLConfigureFn<IosSigningKeyConfiguration>
    ): IosSigner = aliasMutationMutex.withLock { withContext(dispatcher) {
        memScoped {
            if (hasSecKeyAlias(alias))
                throw NoSuchElementException("Key with alias $alias already exists")
        }

        val config: IosSigningKeyConfiguration = DSL.resolve(::IosSigningKeyConfiguration, configure)
        val createdKeyReferences = mutableListOf<CreatedItem>()
        fun rollback(failure: Throwable) {
            createdKeyReferences.forEach { item ->
                try { item.delete() }
                catch (cleanup: Throwable) { failure.addSuppressed(cleanup.nonFatalOrThrow()) }
            }
            createdKeyReferences.clear()
        }
        try {
            val usedSecureEnclave: Boolean
            val publicKey: PublicKey
            val allowKeyAgreement: Boolean
            val allowDecryption: Boolean
            val allowSigning: Boolean
            val algSpecificMetadata: JsonElement?
            var opaqueFailure: UnsupportedCryptoException? = null
            val opaqueKey = memScoped {
                val accessControl = createAccessControl(config, useSecureEnclave = config.hardware.v.backing != DISCOURAGED)
                try {
                    ServiceLoader.load<IosKeychainOperationsProvider>()
                        .get(config) { generateOpaqueKey(alias, it, accessControl) }
                } catch (failure: UnsupportedCryptoException) {
                    if (failure.suppressedExceptions.isNotEmpty()) opaqueFailure = failure
                    null
                }
            }
            if (opaqueKey != null) {
                usedSecureEnclave = opaqueKey.usedSecureEnclave
                if (config.hardware.v.backing == REQUIRED && !usedSecureEnclave)
                    throw UnsupportedCryptoException("Generated key is not backed by the Secure Enclave")
                publicKey = opaqueKey.publicKey
                allowSigning = opaqueKey.allowSigning
                allowDecryption = opaqueKey.allowDecryption
                allowKeyAgreement = opaqueKey.allowKeyAgreement
                algSpecificMetadata = opaqueKey.algSpecific
            } else memScoped {
                val attributes = try {
                    ServiceLoader.load<IosKeychainOperationsProvider>().get(alias) { makeKeyAttributes(it, config) }
                } catch (failure: UnsupportedCryptoException) {
                    opaqueFailure?.let(failure::addSuppressed)
                    throw failure
                }
                val attr = attributes.dictionary
                algSpecificMetadata = attributes.algSpecificMetadata
                allowSigning = attributes.purposes.signing
                allowDecryption = attributes.purposes.decryption
                allowKeyAgreement = attributes.purposes.keyAgreement

                data class KeyPair(val public: OwnedCFValue<SecKeyRef>, val private: OwnedCFValue<SecKeyRef>)
                fun generate(useSecureEnclave: Boolean): KeyPair {
                    if (useSecureEnclave)
                        attr[kSecAttrTokenID] = kSecAttrTokenIDSecureEnclave
                    else
                        CFDictionaryRemoveValue(attr, kSecAttrTokenID)

                    attr.get<CFMutableDictionaryRef>(kSecPrivateKeyAttrs).value[kSecAttrAccessControl] =
                        createAccessControl(config, useSecureEnclave)
                    // without it, the public key (which carries the metadata) gets the default class
                    // kSecAttrAccessibleWhenUnlocked and cannot be read while the device is locked
                    attr.get<CFMutableDictionaryRef>(kSecPublicKeyAttrs).value[kSecAttrAccessible] =
                        config.hardware.v.accessibility()

                    memScoped {
                        Napier.v { "Ready to generate iOS keypair for alias $alias (secure enclave? $useSecureEnclave)" }
                        val pubkeyVar = alloc<SecKeyRefVar>()
                        val privkeyVar = alloc<SecKeyRefVar>()
                        val status = SecKeyGeneratePair(attr, pubkeyVar.ptr, privkeyVar.ptr)
                        val public = pubkeyVar.value?.adopt()
                        val private = privkeyVar.value?.adopt()
                        // register for rollback immediately, before any further Keychain call can fail
                        if (public != null) createdKeyReferences +=
                            CreatedItem.Key(alias, kSecAttrKeyClassPublic, KeychainTags.PUBLIC_KEYS)
                        if (private != null) createdKeyReferences +=
                            CreatedItem.Key(alias, kSecAttrKeyClassPrivate, KeychainTags.PRIVATE_KEYS)

                        if (status == errSecSuccess && public != null && private != null) {
                            return KeyPair(public, private)
                        }
                        val failure = CFCryptoOperationFailed("generate key", status)
                        rollback(failure)
                        if (status == -50 && useSecureEnclave && failure.suppressedExceptions.isEmpty())
                            throw UnsupportedCryptoException("The iOS Secure Enclave does not support this configuration.", failure)
                        throw failure
                    }
                }

                val keyPair = when (config.hardware.v.backing) {
                    is REQUIRED -> generate(true)
                    is PREFERRED -> try {
                        generate(true)
                    } catch (x: UnsupportedCryptoException) {
                        Napier.v("Secure Enclave generation failed with PREFERRED, falling back to without", x)
                        generate(false)
                    }
                    is DISCOURAGED -> generate(false)
                }
                usedSecureEnclave = kSecAttrTokenIDSecureEnclave.toKotlinString() == corecall {
                    SecKeyCopyAttributes(keyPair.private.value).also { defer { CFRelease(it) } }
                }.getAndTake<String?>(kSecAttrTokenID)

                if (config.hardware.v.backing == REQUIRED)
                    require(usedSecureEnclave) { "Requested secure enclave key but received non-secure enclave key?" }

                publicKey = keyPair.public.value.toPublicKey()
            }

            val attestation = if (usedSecureEnclave) {
                config.hardware.v.attestation.v?.let { attestationConfig ->
                    val service = DCAppAttestService.sharedService
                    if (!service.isSupported()) {
                        if (config.hardware.v.backing == REQUIRED) {
                            throw UnsupportedCryptoException("App Attestation is unavailable")
                        }
                        Napier.v { "attestation is unsupported by the device" }
                        return@let null
                    }
                    Napier.v { "going to create attestation for key $alias" }
                    val keyId = swiftasync {
                        service.generateKeyWithCompletionHandler(callback)
                    }
                    Napier.v { "created attestation key (keyId = $keyId)" }

                    val clientData = IosHomebrewAttestation.ClientData(
                        publicKey = publicKey, challenge = attestationConfig.challenge)
                    val clientDataJSON = clientData.prepareDigestInput()

                    val digest = Digest.SHA256.digest(clientDataJSON)
                    val assertionKeyAttestation = swiftasync {
                        service.attestKey(keyId, digest.toNSData(), callback)
                    }.toByteArray()
                    Napier.v { "attested key (${assertionKeyAttestation.toHexString()})" }

                    return@let IosHomebrewAttestation(
                        attestation = assertionKeyAttestation,
                        clientDataJSON = clientDataJSON)
                }
            } else null

            currentCoroutineContext().ensureActive()
            val metadata = IosKeyMetadata(
                attestation = attestation,
                rawUnlockTimeout = config.hardware.v.protection.v?.timeout,
                allowSigning = allowSigning,
                allowDecryption = allowDecryption,
                allowKeyAgreement = allowKeyAgreement,
                algSpecific = algSpecificMetadata
            ).also {
                if (opaqueKey != null) createdKeyReferences += CreatedItem.Persistent(storeOpaqueRecord(alias, opaqueKey, it, config))
                else storeKeyMetadata(alias, metadata = it)
            }

            Napier.v { "key $alias metadata stored (has attestation? ${attestation != null})" }

            val signerConfiguration = DSL.resolve(::IosSignerConfiguration, config.signer.v)
            return@withContext getSignerInternal(alias, publicKey, metadata, signerConfiguration)
        } catch (e: Throwable) {
            rollback(e)
            throw e
        }
    } }

    override suspend fun getSignerForKey(
        alias: String,
        configure: DSLConfigureFn<IosSignerConfiguration>
    ): IosSigner = aliasMutationMutex.withLock { withContext(dispatcher) {
        val config = DSL.resolve(::IosSignerConfiguration, configure)
        memScoped { getPublicKey(alias) }?.let { publicKey ->
            return@withContext getSignerInternal(alias, publicKey.value.toPublicKey(), getKeyMetadata(alias), config)
        }
        val record = getOpaqueRecord(alias, withKeyBlob = false)
            ?: throw NoSuchElementException("No key for alias $alias exists")
        return@withContext getSignerInternal(alias, PublicKey.fromAsn1(record.spki),
            Json.decodeFromString<IosKeyMetadata>(record.metadata), config)
    } }

    override suspend fun deleteSigningKey(alias: String) = aliasMutationMutex.withLock { withContext(dispatcher) {
        memScoped {
            // deletes both the new bundle-id-free tag and the legacy bundle-id-scoped tag
            (KeychainTags.PUBLIC_KEY_LOOKUP.map { tag ->
                "public key" to cfDictionaryOf(kSecClass to kSecClassKey, kSecAttrKeyClass to kSecAttrKeyClassPublic,
                    kSecAttrApplicationLabel to alias, kSecAttrApplicationTag to tag)
            } + KeychainTags.PRIVATE_KEY_LOOKUP.map { tag ->
                "private key" to cfDictionaryOf(kSecClass to kSecClassKey, kSecAttrKeyClass to kSecAttrKeyClassPrivate,
                    kSecAttrApplicationLabel to alias, kSecAttrApplicationTag to tag)
            } + listOf(
                "opaque key" to opaqueRecordQuery(alias),
            )).map { (kind, query) ->
                val status = SecItemDelete(query)
                if ((status != errSecSuccess) && (status != errSecItemNotFound))
                    CFCryptoOperationFailed(thing = "delete $kind", osStatus = status)
                else
                    null
            }.mapNotNull { it?.message }.let {
                if (it.isNotEmpty())
                    throw CryptoOperationFailed(it.joinToString(","))
            }
        }
    } }
}

internal actual fun getPlatformSigningProvider(configure: DSLConfigureFn<PlatformSigningProviderConfigurationBase>): PlatformSigningProviderI<*,*,*> =
    IosKeychainProvider
