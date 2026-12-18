package at.asitplus.signum.dsl

/**
 * Secure Enclave options for keys in the iOS Keychain. Unlike the common [PlatformSigningKeyConfigurationBase.SecureHardwareConfiguration],
 * the Secure Enclave is not used by default (see [hardware]).
 */
class IosSecureEnclaveConfiguration internal constructor() : PlatformSigningKeyConfigurationBase.SecureHardwareConfiguration() {
    /** Set to true to allow this key to be backed up. */
    var allowBackup = false
    /** When a key is available, relative to the device being unlocked. */
    enum class Availability { ALWAYS, AFTER_FIRST_UNLOCK, WHILE_UNLOCKED }
    /** Specify when this key should be available. Applies to the private key and to the public key stored with it. */
    var availability = Availability.ALWAYS
}

/** Key configuration of the [at.asitplus.signum.supreme.os.IosKeychainProvider]. */
class IosSigningKeyConfiguration internal constructor(): PlatformSigningKeyConfigurationBase<IosSignerConfiguration>()

/**
 * Configure Secure Enclave usage for this key. Without this block, the backing is `DISCOURAGED`, i.e., no Secure Enclave.
 * Within it, the backing defaults to `PREFERRED`.
 */
val IosSigningKeyConfiguration.hardware get() =
    childOrDefault("HARDWARE", ::IosSecureEnclaveConfiguration) {
        backing = DISCOURAGED
    }

/** Signer configuration of the [at.asitplus.signum.supreme.os.IosKeychainProvider]. */
class IosSignerConfiguration internal constructor(): PlatformSignerConfigurationBase()
/** Per-call signing configuration of signers from the [at.asitplus.signum.supreme.os.IosKeychainProvider]. */
typealias IosSignerSigningConfiguration = PlatformSigningProviderSignerSigningConfigurationBase