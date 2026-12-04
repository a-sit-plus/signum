package at.asitplus.signum.dsl

import at.asitplus.signum.dsl.PlatformSigningKeyConfigurationBase.*
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/** Algorithm-specific configuration for a returned ECDSA signer. See [ec]. */
open class ECSignerConfiguration internal constructor(): DSL.Data() {
    /**
     * Explicitly specify the digest to sign over.
     * Omit to default to the only supported digest.
     *
     * If the key stored in hardware supports multiple digests, you need to explicitly specify the digest to use.
     * (By default, hardware keys are configured to only support a single digest.)
     *
     * @see SigningKeyConfiguration.ECConfiguration.digests
     */
    var digest: Digest? = null; set(v) { digestSpecified = true; field = v }
    internal var digestSpecified = false
}

/** Algorithm-specific configuration for a returned RSA signer. See [rsa]. */
open class RSASignerConfiguration internal constructor(): DSL.Data() {

    //this is more convenient, but does not allow customization of PSS except for digest.
    //it would be exact, but nobody supports them anyways, so…
    /**
     * Explicitly specify the digest to sign over.
     * Omit to default to a reasonable default choice.
     *
     * If a key stored in hardware supports multiple digests, you need to explicitly specify the digest to use.
     * (By default, hardware keys are configured to only support a single digest.)
     *
     * @see SigningKeyConfiguration.RSAConfiguration.digests
     */
    lateinit var digest: Digest
    internal val digestSpecified get() = this::digest.isInitialized

    /**
     * Explicitly specify the padding to use.
     * Omit to default to the only supported padding.
     *
     * If the key stored in hardware supports multiple padding modes, you need to explicitly specify the padding to use.
     * (By default, hardware keys are configured to only support a single padding.)
     *
     * @see SigningKeyConfiguration.RSAConfiguration.paddings
     */
    lateinit var padding: RsaAlgorithm.Padding
    internal val paddingSpecified get() = this::padding.isInitialized


}

/** DSL for configuring a signer returned by a signing provider. */
open class SignerConfiguration internal constructor(): DSL.Data()

/** Algorithm-specific configuration for a returned ECDSA signer. Ignored for RSA keys. */
val SignerConfiguration.ec get() =
    childOrDefault("SIGNUM_ECDSA", ::ECSignerConfiguration)

/** Algorithm-specific configuration for a returned RSA signer. Ignored for ECDSA keys. */
val SignerConfiguration.rsa get() =
    childOrDefault("SIGNUM_RSA", ::RSASignerConfiguration)

/** Configures the prompt shown to the user when a key needs to be unlocked. Platforms extend it with their own options. */
open class UnlockPromptConfiguration: DSL.Data() {

    internal val _message = Stackable<String>()
    /** The prompt message to show to the user when asking for unlock */
    var message by _message

    internal val _cancelText = Stackable<String>()
    /** The message to show on the cancellation button */
    var cancelText by _cancelText

    companion object {
        const val defaultMessage = "Please authorize cryptographic signature"
        const val defaultCancelText = "Cancel"
    }
}

/** Base of the signer configuration of persistent platform signing providers. */
open class PlatformSignerConfigurationBase internal constructor(): SignerConfiguration()

/** Configure the authorization prompt that will be shown to the user. */
val PlatformSignerConfigurationBase.unlockPrompt get() =
    childOrDefault("UNLOCK_PROMPT", ::UnlockPromptConfiguration)

/** Base of the per-call signing configuration accepted by [at.asitplus.signum.supreme.os.PlatformSigningProviderSigner]. */
open class PlatformSigningProviderSignerSigningConfigurationBase internal constructor(): DSL.Data()

/** Configure the authorization prompt that will be shown to the user for this signing operation. */
val PlatformSigningProviderSignerSigningConfigurationBase.unlockPrompt get() =
    childOrDefault("UNLOCK_PROMPT", ::UnlockPromptConfiguration)

/** Base of the configuration of persistent platform signing providers. */
open class PlatformSigningProviderConfigurationBase internal constructor(): DSL.Data()
/** Base of the key configuration of signing providers; adds the [signer] configuration of the returned signer. */
open class SigningProviderSigningKeyConfigurationBase<SignerConfigurationT: SignerConfiguration> internal constructor() : SigningKeyConfiguration()

/** Configure the signer that will be returned from [createSigningKey][at.asitplus.signum.supreme.os.SigningProviderI.createSigningKey] */
val <T: SignerConfiguration> SigningProviderSigningKeyConfigurationBase<T>.signer get() = integratedReceiver<T>("SIGNER_CONFIG")

/** Base of the key configuration of persistent platform signing providers: algorithm choice and hardware protection. */
open class PlatformSigningKeyConfigurationBase<SignerConfigurationT: PlatformSignerConfigurationBase> internal constructor(): SigningProviderSigningKeyConfigurationBase<SignerConfigurationT>() {
    /** Resolves the RSA option eagerly, so that invalid RSA parameters fail before any provider touches the platform. */
    override fun validate() {
        super.validate()
        val _ = rsa.v
    }

    /** Requests an attestation of the generated key. Requires secure hardware (see [SecureHardwareConfiguration.backing]). */
    open class AttestationConfiguration internal constructor(): DSL.Data() {
        /** The server-provided attestation challenge */
        lateinit var challenge: ByteArray
        override fun validate() {
            require(this::challenge.isInitialized) { "Server-provided attestation challenge must be set" }
        }
    }

    /** Which authentication factors can unlock the key. At least one must be allowed. */
    open class ProtectionFactorConfiguration internal constructor(): DSL.Data() {
        /** Whether a biometric factor (fingerprint, facial recognition, ...) can authorize this key */
        var biometry = true
        /** Whether additional biometric factors can be added without invalidating the key */
        var biometryWithNewFactors = false; set(v) { field = v; if (v) biometry = true }
        /** Whether a device unlock code, PIN, etc. can authorize this key */
        var deviceLock = true

        override fun validate() {
            require(biometry || deviceLock) { "At least one authentication factor must be permissible" }
            require (biometry || !biometryWithNewFactors) { "You cannot allow future biometric factors but disallow current ones" }
        }
    }

    /** Requires user authentication before the key can be used. */
    open class ProtectionConfiguration internal constructor(): DSL.Data() {
        /** The timeout before this key will need to be unlocked again. */
        var timeout: Duration = 0.seconds
    }

    /**
     * Configures hardware-backed key storage. Platforms extend it with their own options.
     * The `hardware` accessor of a platform key configuration may change the default of [backing].
     */
    open class SecureHardwareConfiguration: DSL.Data() {
        /** Whether to use hardware-backed storage, such as Android Keymaster or Apple's Secure Enclave.
         * @see FeaturePreference */
        var backing: FeaturePreference = PREFERRED
        override fun validate() {
            super.validate()
            require((backing != DISCOURAGED) || (attestation.v == null))
            { "To obtain hardware attestation, enable secure hardware support (do not set backing = DISCOURAGED, use backing = PREFERRED or backing = REQUIRED instead)."}
        }
    }

    /** The operations an EC key may be used for. */
    open class ECPurposeConfiguration internal constructor(): DSL.Data() {
        /** Whether this key can be used for signing data */
        var signing = true
        /** Whether this key can be used for ECDH key agreement */
        var keyAgreement = false
    }

    /** EC key configuration of platform providers; adds [purposes]. */
    open class ECConfiguration internal constructor(): SigningKeyConfiguration.ECConfiguration()

    /** The operations an RSA key may be used for. */
    open class RSAPurposeConfiguration internal constructor(): DSL.Data() {
        /** Whether this key can be used for signing data */
        var signing = true
        /** Whether this key can be used for decrypting data */
        var decrypting = false
    }

    /** RSA key configuration of platform providers; adds [purposes]. */
    open class RSAConfiguration internal constructor(): SigningKeyConfiguration.RSAConfiguration()
}

/** Generates an elliptic-curve key. This is the default. */
val PlatformSigningKeyConfigurationBase<*>.ec get() =
    _algSpecific.defaultOption("EC", ::ECConfiguration)
/** Generates an RSA key. */
val PlatformSigningKeyConfigurationBase<*>.rsa get() =
    _algSpecific.option("RSA", ::RSAConfiguration)

/** Require that this key is stored in some kind of hardware-backed storage, such as Android Keymaster or Apple Secure Enclave. */
val PlatformSigningKeyConfigurationBase<*>.hardware get() =
    childOrNull("HARDWARE",::SecureHardwareConfiguration)

/** Requests an attestation of the generated key. */
val SecureHardwareConfiguration.attestation get() =
    childOrNull("ATTESTATION", ::AttestationConfiguration)
/** Requires user authentication before the key can be used. */
val SecureHardwareConfiguration.protection get() =
    childOrNull("PROTECTION", ::ProtectionConfiguration)

/** Which authentication factors can authorize this key;
 * if multiple factors are specified, any one of them can authorize the key */
val ProtectionConfiguration.factors get() =
    childOrDefault("PROTECTION_FACTORS", ::ProtectionFactorConfiguration)
/** The operations this EC key may be used for. */
val ECConfiguration.purposes get() =
    childOrDefault("PURPOSES", ::ECPurposeConfiguration)
/** The operations this RSA key may be used for. */
val RSAConfiguration.purposes get() =
    childOrDefault("PURPOSES", ::RSAPurposeConfiguration)