package at.asitplus.signum.supreme.os

import android.annotation.SuppressLint
import android.os.Build
import android.security.keystore.*
import androidx.biometric.BiometricPrompt
import androidx.biometric.BiometricPrompt.AuthenticationResult
import androidx.biometric.BiometricPrompt.CryptoObject
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.fragment.app.FragmentActivity
import at.asitplus.awesn1.Asn1StructuralException
import at.asitplus.catchingUnwrapped
import at.asitplus.nonFatalOrThrow
import at.asitplus.signum.ProviderOperationFailed
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.*
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.agree.KeyAgreementPublicValue
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.leaf
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.supreme.AppLifecycleMonitor
import com.ionspin.kotlin.bignum.integer.base63.toJavaBigInteger
import io.github.aakira.napier.Napier
import kotlinx.coroutines.*
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import java.security.*
import java.security.PrivateKey
import java.security.cert.CertificateFactory
import java.security.spec.ECGenParameterSpec
import java.security.spec.RSAKeyGenParameterSpec
import java.time.Instant
import java.util.*
import javax.security.auth.x500.X500Principal
import kotlin.math.max
import at.asitplus.signum.indispensable.sign.RsaAlgorithm.Padding as RSAPadding
import at.asitplus.signum.indispensable.sign.Signer as SignerI
import java.security.Signature as JCASignature

internal sealed interface FragmentContext {
    @JvmInline value class OfActivity(val activity: FragmentActivity): FragmentContext
    @JvmInline value class OfFragment(val fragment: Fragment): FragmentContext
}

private val dispatcher = Dispatchers.IO.limitedParallelism(1, "Android Keystore Operations")

/**
 * Resolve [what] differently based on whether the [vA]lue was [spec]ified.
 *
 * * [spec] = `true`: Check if [valid] contains [nameMap] applied to [vA()][vA], return [vA()][vA] if yes, throw otherwise
 * * [spec] = `false`: Check if [valid] contains exactly one element, if yes, return the [E] from [possible] for which [nameMap] returns that element, throw otherwise
 */
private inline fun <reified E> resolveOption(what: String, valid: Array<String>, possible: Sequence<E>, spec: Boolean, vA: ()->E, crossinline nameMap: (E)->String): E =
    when (spec) {
        true -> {
            val v = vA()
            val vStr = nameMap(v)
            if (!valid.any { it.equals(vStr, ignoreCase=true) })
                throw IllegalArgumentException("Key does not support $what $v; supported: ${valid.joinToString(", ")}")
            v
        }
        false -> {
            if (valid.size != 1)
                throw IllegalArgumentException("Key supports multiple ${what}s (${valid.joinToString(", ")}). You need to specify $what in signer configuration.")
            val only = valid.first()
            possible.find {
                nameMap(it).equals(only, ignoreCase=true)
            } ?: throw UnsupportedCryptoException("Unsupported $what $only; supported: ${valid.joinToString(", ")}")
        }
    }

/**
 * The Android Key Store could not generate a key, for example because a secure lock screen is required but not set
 * up, or because a `REQUIRED` hardware preference cannot be met.
 *
 * Unlike a generic [ProviderOperationFailed], it keeps the platform's message and [cause] (such as an
 * `InvalidAlgorithmParameterException` or a `KeyStoreException` with its error code). These describe the device state
 * and the key parameters; the key material never leaves the Key Store.
 */
class AndroidKeyGenerationFailed internal constructor(message: String, cause: Throwable? = null) :
    ProviderOperationFailed(
        operation = "Android Keystore key generation",
        provider = "AndroidKeyStoreProvider",
        failureType = cause?.let { it::class.simpleName },
        message = message,
    ) {
    init {
        if (cause != null) initCause(cause)
    }
}

private fun keyGenerationFailed(message: String, cause: Throwable? = null) = AndroidKeyGenerationFailed(message, cause)

// @Service
/**
 * Extension point of the [AndroidKeyStoreProvider]: decides how key pairs are generated in the Android Key Store and
 * which [AndroidKeystoreSigner] wraps a stored key. Implementations are discovered through the [ServiceLoader] and
 * tried in order (the most recently registered first).
 *
 * Selection follows the Signum provider contract: returning `null` or throwing [UnsupportedCryptoException] declines
 * a request, so that the next provider is tried. Decline before any side effect (in particular, before a key is
 * generated). Throwing [ProviderOperationFailed], or any other exception, fails terminally: no further provider is
 * consulted, and Signum removes whatever entry was created for the alias. Signum converts other exceptions into a
 * safe [ProviderOperationFailed]; a late decline after a side effect cannot be detected and must not happen.
 *
 * Hardware rules of the default [generateKeyPair] (configured through `hardware { }`):
 * * `strongBox = REQUIRED`: if [supportsStrongBox] is `false` for the algorithm, or StrongBox is unavailable,
 *   creation fails with [AndroidKeyGenerationFailed]; `PREFERRED` falls back to a non-StrongBox key; `DISCOURAGED` never
 *   uses StrongBox.
 * * `backing = REQUIRED` (or `strongBox = REQUIRED`): if the generated key is not inside secure hardware (or not in
 *   StrongBox), [AndroidKeyStoreProvider] removes it and fails with [AndroidKeyGenerationFailed]. `PREFERRED` accepts
 *   whatever the Key Store produced.
 */
interface AndroidKeyStoreOperationsProvider {
    /** Whether the JCA [algorithm] returned by [initKeyGenSpec] supports StrongBox. */
    @SignumInternals
    fun supportsStrongBox(algorithm: String): Boolean = true

    /**
     * Allows overriding the entire key pair generation process if desired.
     * You will need to handle the entire [config] object, including attestation settings.
     * **This is likely not what you want to override**. A default implementation that forwards to [initKeyGenSpec] is provided.
     *
     * If you override this function, [initKeyGenSpec] becomes unused and can be dummied out
     *
     * Return `null` or throw [UnsupportedCryptoException] (without side effects) to decline [config], so that the next
     * provider is tried. Any other exception aborts key creation; Signum then removes whatever entry was created for
     * [alias]. (The default implementation propagates [initKeyGenSpec]'s outcome, see there, and reports Key Store
     * errors as [AndroidKeyGenerationFailed].)
     */
    @OptIn(SignumInternals::class)
    fun generateKeyPair(alias: String, config: AndroidSigningKeyConfiguration): KeyPair? {
        // discovery: initKeyGenSpec is side-effect-free; null or UnsupportedCryptoException declines the request
        val (algorithm, builder) = initKeyGenSpec(alias, config) ?: return null
        val strongBoxSupported = supportsStrongBox(algorithm)
        val strongBoxPreference = config.hardware.v?.strongBox
        if (!strongBoxSupported && strongBoxPreference == REQUIRED)
            throw keyGenerationFailed("StrongBox is required, but the selected algorithm does not support it")
        builder.apply {
            setCertificateNotBefore(Date.from(Instant.now()))
            setCertificateSubject(X500Principal("CN=$alias")) // TODO
            config.hardware.v?.let { hw ->
                hw.attestation.v?.let {
                    setAttestationChallenge(it.challenge)
                }
                hw.protection.v?.let {
                    setInvalidatedByBiometricEnrollment(it.factors.v.biometry &&
                            !it.factors.v.biometryWithNewFactors)
                    setUserAuthenticationRequired(true)
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        setUserAuthenticationParameters(it.timeout.inWholeSeconds.toInt(),
                            (if (it.factors.v.biometry) KeyProperties.AUTH_BIOMETRIC_STRONG else 0) or
                                    (if (it.factors.v.deviceLock) KeyProperties.AUTH_DEVICE_CREDENTIAL else 0))
                    } else {
                        it.factors.v.let { factors -> when {
                            factors.biometry && !factors.deviceLock -> {
                                @Suppress("DEPRECATION")
                                setUserAuthenticationValidityDurationSeconds(-1)
                            }
                            else -> {
                                @Suppress("DEPRECATION")
                                setUserAuthenticationValidityDurationSeconds(max(1, it.timeout.inWholeSeconds.toInt()))
                            }
                        }}
                    }
                }
            }
        }
        fun generate(useStrongBox: Boolean) =
            KeyPairGenerator.getInstance(algorithm, "AndroidKeyStore")
                .apply { initialize(builder.apply { setIsStrongBoxBacked(useStrongBox) }.build()) }
                .generateKeyPair()
        try {
            if (!strongBoxSupported) return generate(false)
            return when (strongBoxPreference) {
                REQUIRED ->
                    try { generate(true) }
                    catch (x: StrongBoxUnavailableException) {
                        throw keyGenerationFailed("StrongBox is required, but unavailable", x)
                    }
                PREFERRED ->
                    try { generate(true) }
                    catch (_: StrongBoxUnavailableException) { generate(false) }
                DISCOURAGED, null ->
                    generate(false)
            }
        } catch (x: GeneralSecurityException) { // e.g. "Secure lock screen must be enabled …"
            throw keyGenerationFailed("Android Keystore key generation failed: ${x.message}", x)
        } catch (x: ProviderException) { // a KeyStoreException from the Key Store service, wrapped by the JCA
            throw keyGenerationFailed("Android Keystore key generation failed: ${x.message}", x)
        }
    }

    /**
     * Set up a [KeyGenParameterSpec.Builder] for the configured algorithm-specific key configuration, if supported.
     * Returns the `algorithm` string for [KeyPairGenerator.getInstance] and the partially-built `Builder`.
     * If unsupported, return `null` or throw [UnsupportedCryptoException]; either way, the next provider is tried.
     * This function must therefore not have side effects. Any other exception fails key creation terminally.
     *
     * Implementations should only handle algorithm-specific setup, i.e., [java.security.spec.AlgorithmParameterSpec],
     * digests, paddings, etc., as appropriate for the implemented algorithm. Certificate/attestation setup is handled
     * by Signum.
     *
     * If full control over the key construction (including certificates, attestations, etc.) is desired, override
     * [generateKeyPair] and dummy this function out.
     * (This function is only used in [generateKeyPair]'s default implementation.)
     */
    fun initKeyGenSpec(alias: String, config: AndroidSigningKeyConfiguration): Pair<String, KeyGenParameterSpec.Builder>?

    /**
     * Construct an [AndroidKeystoreSigner] for the given values.
     * Implementers likely only need to determine the [SignatureAlgorithm] to expose, and have their subclass
     * implement the relevant marker interface (e.g., [at.asitplus.signum.indispensable.sign.ECDSASigner] or
     * [at.asitplus.signum.indispensable.sign.RSASigner]), if applicable.
     *
     * Independently of this provider, they also need to integrate with X.509 classes to ensure certificate/public key
     * parsing for their algorithm works, as the public key is retrieved from the key's key store certificate.
     */
    fun getAndroidKeystoreSigner(jcaPrivateKey: PrivateKey, alias: String, keyInfo: KeyInfo,
                                 config: AndroidSignerConfiguration, publicKey: PublicKey,
                                 attestation: AndroidKeystoreAttestation?): AndroidKeystoreSigner?
}

private fun getAndroidKeystoreRSAParams(digest: Digest): RsaAlgorithm.Parameters<*> =
    RsaAlgorithm.Parameters.PssPadded(
        digest = digest,
        mgfAlgorithm = RsaAlgorithm.Parameters.PssPadded.MaskGenerationFunction.Pkcs1Mgf1(digest),
        saltLength = digest.outputLength.bytes,
        trailerField = 1,
    )

/** Built-in [AndroidKeyStoreOperationsProvider]: handles EC keys on built-in curves and RSA keys. */
object SupremeAndroidKeyStoreOperationsProvider : AndroidKeyStoreOperationsProvider {
    @SuppressLint("WrongConstant")
    override fun initKeyGenSpec(
        alias: String,
        config: AndroidSigningKeyConfiguration
    ): Pair<String, KeyGenParameterSpec.Builder>? {
        val algSpec = DSL.options(config.ec, config.rsa)
            ?: throw UnsupportedCryptoException("Unknown chosen key type")
        if (algSpec is SigningKeyConfiguration.ECConfiguration && !algSpec.curve.isBuiltIn) return null
        val builder = KeyGenParameterSpec.Builder(alias,
                (if (algSpec.allowsSigning) KeyProperties.PURPOSE_SIGN else 0) or
                    (if (algSpec.allowsKeyAgreement) KeyProperties.PURPOSE_AGREE_KEY else 0))
        return when (algSpec) {
            is SigningKeyConfiguration.RSAConfiguration ->
                Pair(KeyProperties.KEY_ALGORITHM_RSA, builder.apply {
                    setAlgorithmParameterSpec(
                        RSAKeyGenParameterSpec(algSpec.bits, algSpec.publicExponent.toJavaBigInteger()))
                    setDigests(*algSpec.digests.map(::keyProperty).toTypedArray())
                    setSignaturePaddings(*algSpec.paddings.map(::keyProperty).toTypedArray())
                })
            is SigningKeyConfiguration.ECConfiguration ->
                Pair(KeyProperties.KEY_ALGORITHM_EC, builder.apply {
                    val curveName = checkNotNull(IndispensableJcaExtensionProvider.jcaNameForCurve(algSpec.curve))
                    setAlgorithmParameterSpec(ECGenParameterSpec(curveName))
                    setDigests(*algSpec.digests.map(::keyProperty).toTypedArray())
                })
            else -> throw UnsupportedCryptoException("Unknown algorithm is configured")
        }
    }

    private fun keyProperty(digest: Digest?) = when (digest) {
        is WellKnownDigest.SHA1 -> KeyProperties.DIGEST_SHA1
        is WellKnownDigest.SHA256 -> KeyProperties.DIGEST_SHA256
        is WellKnownDigest.SHA384 -> KeyProperties.DIGEST_SHA384
        is WellKnownDigest.SHA512 -> KeyProperties.DIGEST_SHA512
        null -> KeyProperties.DIGEST_NONE
        else -> throw UnsupportedCryptoException("Unknown digest $digest")
    }
    private fun keyProperty(padding: RsaAlgorithm.Padding) = when (padding) {
        RsaAlgorithm.Padding.PSS -> KeyProperties.SIGNATURE_PADDING_RSA_PSS
        RsaAlgorithm.Padding.PKCS1 -> KeyProperties.SIGNATURE_PADDING_RSA_PKCS1
    }
    private fun jcaComponent(digest: WellKnownDigest?) = when (digest) {
        null -> "NONE"
        is WellKnownDigest.SHA1 -> "SHA1"
        is WellKnownDigest.SHA256 -> "SHA256"
        is WellKnownDigest.SHA384 -> "SHA384"
        is WellKnownDigest.SHA512 -> "SHA512"
    }
    private fun jcaComponent(padding: RsaAlgorithm.Padding) = when (padding) {
        RsaAlgorithm.Padding.PSS -> "RSA/PSS"
        RsaAlgorithm.Padding.PKCS1 -> "RSA"
    }
    override fun getAndroidKeystoreSigner(
        jcaPrivateKey: PrivateKey, alias: String, keyInfo: KeyInfo, config: AndroidSignerConfiguration,
        publicKey: PublicKey, attestation: AndroidKeystoreAttestation?
    ): AndroidKeystoreSigner? = when (publicKey) {
        is EcdsaPublicKey -> if (!publicKey.curve.isBuiltIn) null else {
            val ecConfig = config.ec.v
            val digest = resolveOption("digest", keyInfo.digests, WellKnownDigest.entries.asSequence() + sequenceOf<WellKnownDigest?>(null), ecConfig.digestSpecified, { ecConfig.digest as WellKnownDigest }, ::keyProperty)
            AndroidKeystoreSigner.ECDSA(
                jcaPrivateKey, alias, keyInfo, "${jcaComponent(digest)}withECDSA",
                config, publicKey, attestation,
                EcdsaAlgorithm(digest, publicKey.curve)
            )
        }
        is RsaPublicKey -> {
            val rsaConfig = config.rsa.v
            val digest = resolveOption("digest", keyInfo.digests, WellKnownDigest.entries.asSequence(), rsaConfig.digestSpecified, { rsaConfig.digest as WellKnownDigest }, ::keyProperty)
            val padding = resolveOption<RSAPadding>("padding", keyInfo.signaturePaddings, RSAPadding.entries.asSequence(), rsaConfig.paddingSpecified, { rsaConfig.padding }, ::keyProperty)
            AndroidKeystoreSigner.RSA(
                jcaPrivateKey, alias, keyInfo, "${jcaComponent(digest)}with${jcaComponent(padding)}",
                config, publicKey, attestation,
                when (padding) {
                    RSAPadding.PKCS1 -> RsaAlgorithm(RSAPadding.PKCS1, digest)
                    RSAPadding.PSS -> RsaAlgorithm(getAndroidKeystoreRSAParams(digest))
                })
        }
        else -> throw UnsupportedCryptoException("Unknown public key type")
    }
}

/**
 * A provider that manages keys in the [Android Key Store](https://developer.android.com/privacy-and-security/keystore).
 *
 * Key creation fails with [NoSuchElementException] if the alias is already taken. If key generation fails after
 * the key store entry was created, the entry is removed again.
 * Hardware backing and StrongBox are configured through [AndroidSigningKeyConfiguration.hardware]; see
 * [AndroidKeyStoreOperationsProvider] for the `PREFERRED` / `REQUIRED` rules. An unmet `REQUIRED` preference fails
 * with [AndroidKeyGenerationFailed] and leaves no entry behind. Key Store errors during generation (for example a
 * missing secure lock screen) also surface as [AndroidKeyGenerationFailed], with the platform's message and cause.
 */
object AndroidKeyStoreProvider:
    PlatformSigningProviderI<AndroidKeystoreSigner, AndroidSignerConfiguration, AndroidSigningKeyConfiguration>
{

    private val ks: KeyStore get() =
        KeyStore.getInstance("AndroidKeyStore").apply { load(null, null) }

    override suspend fun createSigningKey(
        alias: String,
        configure: DSLConfigureFn<AndroidSigningKeyConfiguration>
    ) = withContext(dispatcher) {
        if (ks.containsAlias(alias)) {
            throw NoSuchElementException("Key with alias $alias already exists")
        }
        val config = DSL.resolve(::AndroidSigningKeyConfiguration, configure)
        // The alias did not exist above, so any entry present after a failure below was created by this call.
        try {
            // Provider contract: null / UnsupportedCryptoException declines; anything else is terminal.
            val _ = ServiceLoader.load<AndroidKeyStoreOperationsProvider>()
                .getSuspending(config) { generateKeyPair(alias, it) }

            // the key exists now: no signer for it is a terminal failure, not a decline
            val signer = try {
                getSignerForKey(alias, config.signer.v)
            } catch (x: UnsupportedCryptoException) {
                throw ProviderOperationFailed(operation = "Android Keystore signer construction",
                    provider = "AndroidKeyStoreProvider", failureType = x::class.simpleName)
            }
            config.hardware.v?.let { hw ->
                if (hw.strongBox == REQUIRED && signer.isStrongBoxBacked == false) {
                    throw keyGenerationFailed("StrongBox is required, but the generated key is not backed by StrongBox")
                }
                if ((hw.backing == REQUIRED || hw.strongBox == REQUIRED) && !signer.isInsideSecureHardware) {
                    throw keyGenerationFailed("Secure hardware is required, but the generated key is not inside it")
                }
            }
            return@withContext signer
        } catch (failure: Throwable) {
            try { if (ks.containsAlias(alias)) ks.deleteEntry(alias) } catch (cleanupFailure: Throwable) {
                failure.addSuppressed(cleanupFailure.nonFatalOrThrow())
            }
            throw failure
        }
    }

    override suspend fun getSignerForKey(
        alias: String,
        configure: DSLConfigureFn<AndroidSignerConfiguration>
    ): AndroidKeystoreSigner = withContext(dispatcher) {
        val config = DSL.resolve(::AndroidSignerConfiguration, configure)
        val jcaPrivateKey = ks.getKey(alias, null) as? PrivateKey
            ?: throw NoSuchElementException("No key for alias $alias exists")
        val publicKey: PublicKey
        val attestation: AndroidKeystoreAttestation?
        ks.getCertificateChain(alias).let { chain ->
                        catchingUnwrapped { chain.map { Certificate.fromAsn1(it.encoded) } }.let { r ->
                if (r.isSuccess) r.getOrThrow().let {
                    publicKey = it.leaf.publicKey
                    attestation = if (it.size > 1) AndroidKeystoreAttestation(it) else null
                } else r.exceptionOrNull()!!.let {
                    if ((it is Asn1StructuralException) &&
                        (Build.VERSION.SDK_INT <= Build.VERSION_CODES.R) &&
                        (chain.size == 1) &&
                        (chain.first().encoded.takeLast(5) == listOf(0x03,0x03,0x00,0x30,0x00).map(Int::toByte))) {
                        Napier.v { "Correcting Android 10 AKS signature bug" }
                        publicKey = CertificateFactory.getInstance("X.509")
                            .generateCertificate(chain.first().encoded.inputStream())
                            .publicKey.toPublicKey()
                        attestation = null
                    } else throw it
                }
            }
        }

        val keyInfo = KeyFactory.getInstance(jcaPrivateKey.algorithm)
            .getKeySpec(jcaPrivateKey, KeyInfo::class.java)

        return@withContext ServiceLoader.load<AndroidKeyStoreOperationsProvider>().getSuspending(publicKey) {
            getAndroidKeystoreSigner(jcaPrivateKey, alias, keyInfo, config, it, attestation)
        }
    }

    override suspend fun deleteSigningKey(alias: String) { withContext(dispatcher) {
        ks.deleteEntry(alias)
    } }
}

/**
 * A [Signer][at.asitplus.signum.indispensable.sign.Signer] for a key stored in the Android Key Store.
 * If the key requires user authentication, signing shows a biometric prompt, which needs a [FragmentActivity]
 * (the current one by default, or the one set in the signer configuration).
 * [keyInfo] exposes the key's properties as reported by the Key Store.
 */
abstract class AndroidKeystoreSigner protected constructor(
    internal val jcaPrivateKey: PrivateKey,
    final override val alias: String,
    val keyInfo: KeyInfo,
    /** The Android KeyStore does not support setParams or similar. Each algorithm has a string identifier. */
    private val algorithmString: String,
    protected val config: AndroidSignerConfiguration,
    final override val attestation: AndroidKeystoreAttestation?
) : PlatformSigningProviderSigner<AndroidSignerSigningConfiguration, AndroidKeystoreAttestation> {

    final override val mayRequireUserUnlock: Boolean get() = this.needsAuthentication

    /**
     * Shows the biometric prompt and suspends until the user authenticates.
     * Cancelling the calling coroutine dismisses the prompt.
     *
     * @throws UnlockFailed if authentication fails or is dismissed by the user
     */
    protected suspend fun attemptBiometry(config: DSL.ConfigStack<AndroidUnlockPromptConfiguration>, forSpecificKey: CryptoObject?) {
        val effectiveContext = config.getProperty(
            AndroidUnlockPromptConfiguration::explicitContext,
            checker = AndroidUnlockPromptConfiguration::hasExplicitContext, default = {
                (AppLifecycleMonitor.currentActivity as? FragmentActivity)?.let(FragmentContext::OfActivity)
                    ?: throw UnsupportedOperationException("The requested key with alias $alias requires unlock, but the current activity is not a FragmentActivity or could not be determined. " +
                    "Pass either { fragment = } or { activity = } inside authPrompt {}.")
            })
        val executor = when (effectiveContext) {
            is FragmentContext.OfActivity -> ContextCompat.getMainExecutor(effectiveContext.activity)
            is FragmentContext.OfFragment -> ContextCompat.getMainExecutor(effectiveContext.fragment.context)
        }
        suspendCancellableCoroutine { cont ->
            executor.asCoroutineDispatcher().let(::CoroutineScope).launch {
                try {
                    val promptInfo = BiometricPrompt.PromptInfo.Builder().apply {
                        setTitle(config.getProperty(
                            AndroidUnlockPromptConfiguration::_message,
                            default = UnlockPromptConfiguration.defaultMessage))
                        setNegativeButtonText(config.getProperty(
                            AndroidUnlockPromptConfiguration::_cancelText,
                            default = UnlockPromptConfiguration.defaultCancelText))
                        config.getProperty(AndroidUnlockPromptConfiguration::_subtitle,null)?.let(this::setSubtitle)
                        config.getProperty(AndroidUnlockPromptConfiguration::_description,null)?.let(this::setDescription)
                        config.getProperty(AndroidUnlockPromptConfiguration::_allowedAuthenticators,null)?.let(this::setAllowedAuthenticators)
                        config.getProperty(AndroidUnlockPromptConfiguration::_confirmationRequired,null)?.let(this::setConfirmationRequired)
                    }.build()
                    val siphon = object: BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: AuthenticationResult) {
                            if (cont.isActive) cont.resume(Unit)
                        }
                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            if (cont.isActive) cont.resumeWithException(UnlockFailed("$errString (code $errorCode)"))
                        }
                        override fun onAuthenticationFailed() {
                            config.forEach { it.invalidBiometryCallback?.invoke() }
                        }
                    }
                    val prompt = when (effectiveContext) {
                        is FragmentContext.OfActivity -> BiometricPrompt(effectiveContext.activity, executor, siphon)
                        is FragmentContext.OfFragment -> BiometricPrompt(effectiveContext.fragment, executor, siphon)
                    }
                    cont.invokeOnCancellation {
                        executor.execute { prompt.cancelAuthentication() }
                    }
                    if (!cont.isActive) return@launch
                    when (forSpecificKey) {
                        null -> prompt.authenticate(promptInfo)
                        else -> prompt.authenticate(promptInfo, forSpecificKey)
                    }
                } catch (e: Throwable) {
                    if (cont.isActive) cont.resumeWithException(e)
                }
            }
        }
    }

    internal suspend fun getJCASignature(signingConfig: AndroidSignerSigningConfiguration): JCASignature =
        JCASignature.getInstance(algorithmString).also {
            if (needsAuthenticationForEveryUse) {
                it.initSign(jcaPrivateKey)
                attemptBiometry(DSL.ConfigStack(signingConfig.unlockPrompt.v, config.unlockPrompt.v), CryptoObject(it))
            } else {
                try {
                    it.initSign(jcaPrivateKey)
                } catch (_: UserNotAuthenticatedException) {
                    attemptBiometry(DSL.ConfigStack(signingConfig.unlockPrompt.v, config.unlockPrompt.v), null)
                    it.initSign(jcaPrivateKey)
                }
            }
        }

    override suspend fun trySetupUninterruptedSigning(configure: DSLConfigureFn<AndroidSignerSigningConfiguration>) {
        if (needsAuthentication && !needsAuthenticationForEveryUse) {
            withContext(dispatcher) { getJCASignature(DSL.resolve(::AndroidSignerSigningConfiguration, configure)) }
        }
    }

    override suspend fun sign(
        data: SignatureInput,
        configure: DSLConfigureFn<AndroidSignerSigningConfiguration>
    ): SignatureResult<*> = withContext(dispatcher) { SignatureResult.make {
        require(data.format == null)
        val jcaSig = getJCASignature(DSL.resolve(::AndroidSignerSigningConfiguration, configure))
            .let { data.data.forEach(it::update); it.sign() }

        return@make parseSignatureFromJca(jcaSig)
    }}

    /** Parses the signature bytes returned by the JCA into the algorithm's [Signature] type. */
    abstract fun parseSignatureFromJca(jcaSig: ByteArray): Signature

    class ECDSA internal constructor(jcaPrivateKey: PrivateKey,
                                     alias: String,
                                     keyInfo: KeyInfo,
                                     algorithmString: String,
                                     config: AndroidSignerConfiguration,
                                     override val publicKey: EcdsaPublicKey,
                                     attestation: AndroidKeystoreAttestation?,
                                     override val signatureAlgorithm: EcdsaAlgorithm
    )
        : AndroidKeystoreSigner(jcaPrivateKey, alias, keyInfo, algorithmString, config, attestation),
        PlatformSigningProviderSigner.ECDSA<AndroidSignerSigningConfiguration, AndroidKeystoreAttestation>
    {
        override suspend fun keyAgreement(
            publicValue: KeyAgreementPublicValue.ECDH,
            configure: DSLConfigureFn<AndroidSignerSigningConfiguration>
        ) : ByteArray {
            val peer = publicValue.asPublicKey()
            if (!peer.curve.isBuiltIn) throw UnsupportedCryptoException("Android Keystore ECDH does not support curve ${peer.curve.name}")
            require(peer.curve === publicKey.curve) { "ECDH peer curve ${peer.curve.name} does not match local curve ${publicKey.curve.name}" }
            val signingConfig = DSL.resolve(::AndroidSignerSigningConfiguration, configure)
            javax.crypto.KeyAgreement.getInstance("ECDH", "AndroidKeyStore").run {
                //Android bug here: impossible to do for auth-on-every use keys. Earliest possible fix: Android 16, if ever
                try {
                    init(jcaPrivateKey)
                } catch (_: UserNotAuthenticatedException) {
                    attemptBiometry(DSL.ConfigStack(signingConfig.unlockPrompt.v, config.unlockPrompt.v), null)
                    init(jcaPrivateKey)
                }
                doPhase(peer.toJcaPublicKey(), true)
                return generateSecret()
            }
        }

        override fun parseSignatureFromJca(jcaSig: ByteArray) =
            EcdsaSignature.fromRawSignatureValue(jcaSig).withCurve(publicKey.curve)
    }

    class RSA internal constructor(jcaPrivateKey: PrivateKey,
                                   alias: String,
                                   keyInfo: KeyInfo,
                                   algorithmString: String,
                                   config: AndroidSignerConfiguration,
                                   override val publicKey: RsaPublicKey,
                                   attestation: AndroidKeystoreAttestation?,
                                   override val signatureAlgorithm: RsaAlgorithm
    )
        : AndroidKeystoreSigner(jcaPrivateKey, alias, keyInfo, algorithmString, config, attestation), at.asitplus.signum.indispensable.sign.RSASigner
    {
        override fun parseSignatureFromJca(jcaSig: ByteArray) =
            RsaSignature.fromRawSignatureValue(jcaSig)
    }
}

/** Whether using this key requires user authentication. */
val AndroidKeystoreSigner.needsAuthentication inline get() =
    keyInfo.isUserAuthenticationRequired
/** Whether using this key requires user authentication for every single use, i.e., authentication is not valid for any duration. */
val AndroidKeystoreSigner.needsAuthenticationForEveryUse inline get() =
    keyInfo.isUserAuthenticationRequired &&
            (keyInfo.userAuthenticationValidityDurationSeconds <= 0)

/**
 * The Keymaster security level backing this key: one of [KeyProperties.SECURITY_LEVEL_STRONGBOX],
 * [KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT], [KeyProperties.SECURITY_LEVEL_SOFTWARE] or
 * [KeyProperties.SECURITY_LEVEL_UNKNOWN]. Requires API 31+; on older devices returns
 * [KeyProperties.SECURITY_LEVEL_UNKNOWN] (use [isInsideSecureHardware] there; [isStrongBoxBacked] is `null`).
 */
val AndroidKeystoreSigner.securityLevel: Int get() = when {
    (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) -> keyInfo.securityLevel
    else -> KeyProperties.SECURITY_LEVEL_UNKNOWN
}

/** Whether this key is actually backed by a StrongBox secure element (precise on API 31+; null on older devices). */
val AndroidKeystoreSigner.isStrongBoxBacked: Boolean? get() = when {
    (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) -> (securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX)
    else -> null
}

/** Whether this key is inside any secure hardware (TEE or StrongBox; on API 31+ also an unspecified secure environment). */
@Suppress("DEPRECATION")
val AndroidKeystoreSigner.isInsideSecureHardware: Boolean get() = when {
    (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) -> (
            securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
                    securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX ||
                    securityLevel == KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE)

    else -> keyInfo.isInsideSecureHardware
}

internal actual fun getPlatformSigningProvider(configure: DSLConfigureFn<PlatformSigningProviderConfigurationBase>): PlatformSigningProviderI<*,*,*> =
    AndroidKeyStoreProvider
