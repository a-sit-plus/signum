package at.asitplus.signum.supreme.os

import at.asitplus.signum.supreme.sign.checkedForDigestlessEcdsa
import android.annotation.SuppressLint
import android.os.Build
import android.security.keystore.*
import androidx.biometric.BiometricManager.Authenticators
import androidx.biometric.BiometricPrompt
import androidx.biometric.BiometricPrompt.AuthenticationResult
import androidx.biometric.BiometricPrompt.CryptoObject
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.fragment.app.FragmentActivity
import at.asitplus.awesn1.Asn1StructuralException
import at.asitplus.catchingUnwrapped
import at.asitplus.nonFatalOrThrow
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

// @Service
/**
 * Extension point of the [AndroidKeyStoreProvider]: decides how key pairs are generated in the Android Key Store and
 * which [AndroidKeystoreSigner] wraps a stored key. Implementations are discovered through the [ServiceLoader].
 * A null result or a non-fatal exception lets the next provider try. Clean up any side effects before declining.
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
     * A null result or a non-fatal failure lets the next provider try. Overrides must remove any entry they
     * created for [alias] before declining.
     */
    @OptIn(SignumInternals::class)
    suspend fun generateKeyPair(alias: String, config: AndroidSigningKeyConfiguration): KeyPair? {
        val (algorithm, builder) = initKeyGenSpec(alias, config) ?: return null
        val strongBoxSupported = supportsStrongBox(algorithm)
        val strongBoxPreference = config.hardware.v?.strongBox
        if (!strongBoxSupported && strongBoxPreference == REQUIRED)
            throw UnsupportedCryptoException("The selected algorithm does not support StrongBox")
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
        if (!strongBoxSupported) return generate(false)
        return when (strongBoxPreference) {
            REQUIRED ->
                generate(true)
            // StrongBox may accept keys it cannot use: Titan M2 creates SHA-512 RSA keys, then refuses to sign
            // (INVALID_ARGUMENT). So PREFERRED only picks StrongBox where it is guaranteed to work.
            PREFERRED ->
                if (!strongBoxGuaranteedFor(config)) generate(false)
                else try { generate(true) }
                catch (_: StrongBoxUnavailableException) { generate(false) }
            DISCOURAGED, null ->
                generate(false)
        }
    }

    /**
     * Set up a [KeyGenParameterSpec.Builder] for the configured algorithm-specific key configuration, if supported.
     * Returns the `algorithm` string for [KeyPairGenerator.getInstance] and the partially-built `Builder`.
     * Return null for unsupported configurations. This function must have no side effects.
     *
     * Implementations should only handle algorithm-specific setup, i.e., [java.security.spec.AlgorithmParameterSpec],
     * digests, paddings, etc., as appropriate for the implemented algorithm. Certificate/attestation setup is handled
     * by Signum.
     *
     * If full control over the key construction (including certificates, attestations, etc.) is desired, override
     * [generateKeyPair] and dummy this function out.
     * (This function is only used in [generateKeyPair]'s default implementation.)
     */
    suspend fun initKeyGenSpec(alias: String, config: AndroidSigningKeyConfiguration): Pair<String, KeyGenParameterSpec.Builder>?

    /**
     * Construct an [AndroidKeystoreSigner] for the given values.
     * Implementers likely only need to determine the [SignatureAlgorithm] to expose, and have their subclass
     * implement the relevant marker interface (e.g., [at.asitplus.signum.indispensable.sign.ECDSASigner] or
     * [at.asitplus.signum.indispensable.sign.RSASigner]), if applicable.
     *
     * Independently of this provider, they also need to integrate with X.509 classes to ensure certificate/public key
     * parsing for their algorithm works, as the public key is retrieved from the key's key store certificate.
     */
    suspend fun getAndroidKeystoreSigner(jcaPrivateKey: PrivateKey, alias: String, keyInfo: KeyInfo,
                                 config: AndroidSignerConfiguration, publicKey: PublicKey,
                                 attestation: AndroidKeystoreAttestation?): AndroidKeystoreSigner?
}

/**
 * Whether every StrongBox is required to support keys of [config], so that [PREFERRED] may select StrongBox for them.
 * Android Keystore guarantees StrongBox only for EC keys on P-256 and RSA 2048 keys with public exponent 65537, with
 * SHA-256 or no digest. Other algorithms are left to [AndroidKeyStoreOperationsProvider.supportsStrongBox].
 */
private fun strongBoxGuaranteedFor(config: AndroidSigningKeyConfiguration): Boolean =
    when (val spec = DSL.options(config.ec, config.rsa)) {
        is SigningKeyConfiguration.ECConfiguration ->
            spec.curve == ECCurve.SECP_256_R_1 && spec.digests.all { it == null || it == Digest.SHA256 }
        is SigningKeyConfiguration.RSAConfiguration ->
            spec.bits == 2048 && spec.publicExponent == SigningKeyConfiguration.RSAConfiguration.F4 && spec.digests.all { it == Digest.SHA256 }
        else -> true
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
    override suspend fun initKeyGenSpec(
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
    override suspend fun getAndroidKeystoreSigner(
        jcaPrivateKey: PrivateKey, alias: String, keyInfo: KeyInfo, config: AndroidSignerConfiguration,
        publicKey: PublicKey, attestation: AndroidKeystoreAttestation?
    ): AndroidKeystoreSigner? = when (publicKey) {
        is EcdsaPublicKey -> if (!publicKey.curve.isBuiltIn) null else {
            val ecConfig = config.ec.v
            val digest = resolveOption("digest", keyInfo.digests, WellKnownDigest.entries.asSequence() + sequenceOf<WellKnownDigest?>(null), ecConfig.digestSpecified, { ecConfig.digest as WellKnownDigest? }, ::keyProperty)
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
 * Hardware backing and StrongBox are configured through [AndroidSigningKeyConfiguration.hardware].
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
            val _ = ServiceLoader.load<AndroidKeyStoreOperationsProvider>()
                .get(config) { generateKeyPair(alias, it) }

            val signer = getSignerForKey(alias, config.signer.v)
            config.hardware.v?.let { hw ->
                if (hw.strongBox == REQUIRED && signer.isStrongBoxBacked == false) {
                    throw UnsupportedCryptoException("Generated key is not backed by StrongBox")
                }
                if ((hw.backing == REQUIRED || hw.strongBox == REQUIRED) && !signer.isInsideSecureHardware) {
                    throw UnsupportedCryptoException("Generated key is not backed by secure hardware")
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
                    attestation = if (it.size > 1) AndroidKeystoreAttestation(chain.map { c -> c.encoded }) else null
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

        return@withContext ServiceLoader.load<AndroidKeyStoreOperationsProvider>().get(publicKey) {
            getAndroidKeystoreSigner(jcaPrivateKey, alias, keyInfo, config, it, attestation)
        }
    }

    override suspend fun deleteSigningKey(alias: String) { withContext(dispatcher) {
        ks.deleteEntry(alias)
    } }
}

/**
 * The [Authenticators] that can unlock a key, so that the prompt offers the device lock if, and only if, the key accepts
 * it. [authenticationType] is [KeyInfo.getUserAuthenticationType], which exists since API 30. Older versions unlock a key
 * for every use by biometry only, and any other key by the device lock, too.
 */
internal fun unlockAuthenticators(apiLevel: Int, authenticationType: Int, forEveryUse: Boolean): Int = when {
    apiLevel >= Build.VERSION_CODES.R ->
        (if (authenticationType and KeyProperties.AUTH_BIOMETRIC_STRONG != 0) Authenticators.BIOMETRIC_STRONG else 0) or
                (if (authenticationType and KeyProperties.AUTH_DEVICE_CREDENTIAL != 0) Authenticators.DEVICE_CREDENTIAL else 0)
    forEveryUse -> Authenticators.BIOMETRIC_STRONG
    // The prompt rejects BIOMETRIC_STRONG together with DEVICE_CREDENTIAL on these two versions.
    apiLevel in Build.VERSION_CODES.P..Build.VERSION_CODES.Q -> Authenticators.BIOMETRIC_WEAK or Authenticators.DEVICE_CREDENTIAL
    else -> Authenticators.BIOMETRIC_STRONG or Authenticators.DEVICE_CREDENTIAL
}

/** The prompt that [config] describes. It offers [keyAuthenticators] unless [config] names others. */
internal fun promptInfo(
    config: DSL.ConfigStack<AndroidUnlockPromptConfiguration>,
    keyAuthenticators: Int,
): BiometricPrompt.PromptInfo = BiometricPrompt.PromptInfo.Builder().apply {
    val authenticators = config.getProperty(AndroidUnlockPromptConfiguration::_allowedAuthenticators, null) ?: keyAuthenticators
    setTitle(config.getProperty(
        AndroidUnlockPromptConfiguration::_message,
        default = UnlockPromptConfiguration.defaultMessage))
    setAllowedAuthenticators(authenticators)
    // With the device lock on offer, Android puts it where the cancel button would be, and rejects a text for that button.
    if (authenticators and Authenticators.DEVICE_CREDENTIAL == 0) setNegativeButtonText(config.getProperty(
        AndroidUnlockPromptConfiguration::_cancelText,
        default = UnlockPromptConfiguration.defaultCancelText))
    config.getProperty(AndroidUnlockPromptConfiguration::_subtitle,null)?.let(this::setSubtitle)
    config.getProperty(AndroidUnlockPromptConfiguration::_description,null)?.let(this::setDescription)
    config.getProperty(AndroidUnlockPromptConfiguration::_confirmationRequired,null)?.let(this::setConfirmationRequired)
}.build()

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
                    val promptInfo = promptInfo(config, unlockAuthenticators(
                        apiLevel = Build.VERSION.SDK_INT,
                        authenticationType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) keyInfo.userAuthenticationType else 0,
                        forEveryUse = needsAuthenticationForEveryUse))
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
        val input = data.checkedForDigestlessEcdsa(signatureAlgorithm, publicKey)
        val jcaSig = getJCASignature(DSL.resolve(::AndroidSignerSigningConfiguration, configure))
            .let { input.data.forEach(it::update); it.sign() }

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
