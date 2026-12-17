package at.asitplus.signum.dsl

import androidx.fragment.app.Fragment
import androidx.fragment.app.FragmentActivity
import at.asitplus.signum.supreme.os.FragmentContext

/** Hardware backing options for keys in the Android Key Store. */
class AndroidKeymasterConfiguration internal constructor(): PlatformSigningKeyConfigurationBase.SecureHardwareConfiguration() {
    /**
     * Whether to back this key with a StrongBox secure element.
     * - [REQUIRED]: use StrongBox; key generation fails if the device lacks StrongBox or the algorithm/params are unsupported.
     * - [PREFERRED] (default): use StrongBox if available and every StrongBox supports the requested algorithm and
     *   parameters (EC on P-256 or RSA 2048 with public exponent 65537, with SHA-256 or no digest), otherwise
     *   transparently fall back to the device's default security level: the TEE, or software if the device has no
     *   TEE and `backing` allows it. Some StrongBox implementations create keys outside these parameters and then
     *   fail to use them, so [PREFERRED] never relies on them.
     *   (This default applies only if a `hardware {}` block is configured; without one, StrongBox is not used.)
     * - [DISCOURAGED]: do not use StrongBox.
     * @see FeaturePreference
     */
    var strongBox: FeaturePreference = PREFERRED
}

/** Key configuration of the [at.asitplus.signum.supreme.os.AndroidKeyStoreProvider]. */
class AndroidSigningKeyConfiguration internal constructor(): PlatformSigningKeyConfigurationBase<AndroidSignerConfiguration>()

/** Configuration of the biometric prompt shown when an Android Key Store key requires user authentication. */
class AndroidUnlockPromptConfiguration internal constructor(): UnlockPromptConfiguration() {
    /** Explicitly specify the FragmentActivity to use for authentication prompts.
     * You will not need to set this in most cases; the default is the current activity. */
    lateinit var activity: FragmentActivity

    /** Explicitly set the Fragment to base authentication prompts on.
     * You will not need to set this in most cases; the default is the current activity.*/
    lateinit var fragment: Fragment

    internal val explicitContext: FragmentContext
        get() = when {
        this::fragment.isInitialized -> FragmentContext.OfFragment(fragment)
        else                         -> FragmentContext.OfActivity(activity)
    }
    internal val hasExplicitContext get() =
        (this::fragment.isInitialized || this::activity.isInitialized)

    internal val _subtitle = Stackable<String?>()
    /** @see [androidx.biometric.BiometricPrompt.PromptInfo.Builder.setSubtitle] */
    var subtitle by _subtitle

    internal val _description = Stackable<String?>()
    /** @see [androidx.biometric.BiometricPrompt.PromptInfo.Builder.setDescription] */
    var description by _description

    internal val _confirmationRequired = Stackable<Boolean?>()
    /** @see [androidx.biometric.BiometricPrompt.PromptInfo.Builder.setConfirmationRequired] */
    var confirmationRequired by _confirmationRequired

    internal val _allowedAuthenticators = Stackable<Int?>()
    /**
     * Which authenticators the prompt offers. By default, those that can unlock the key.
     * [cancelText] has no effect if the device lock is among them: Android then shows no cancel button.
     * @see [androidx.biometric.BiometricPrompt.PromptInfo.Builder.setAllowedAuthenticators]
     */
    var allowedAuthenticators by _allowedAuthenticators

    /** Called if the provided fingerprint could not be matched, but the user will be allowed to retry. */
    var invalidBiometryCallback: (()->Unit)? = null
}

/** Signer configuration of the [at.asitplus.signum.supreme.os.AndroidKeyStoreProvider]. */
class AndroidSignerConfiguration: PlatformSignerConfigurationBase()

/** Per-call signing configuration of signers from the [at.asitplus.signum.supreme.os.AndroidKeyStoreProvider]. */
class AndroidSignerSigningConfiguration: PlatformSigningProviderSignerSigningConfigurationBase()