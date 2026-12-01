package at.asitplus.signum.supreme.os

import at.asitplus.signum.dsl.PlatformSignerConfigurationBase
import at.asitplus.signum.dsl.PlatformSigningKeyConfigurationBase
import at.asitplus.signum.dsl.PlatformSigningProviderConfigurationBase
import at.asitplus.signum.dsl.PlatformSigningProviderSignerSigningConfigurationBase
import at.asitplus.signum.dsl.SignerConfiguration
import at.asitplus.signum.indispensable.Attestation
import at.asitplus.signum.indispensable.agree.KeyAgreementPublicValue
import at.asitplus.signum.indispensable.sign.SignatureInput
import at.asitplus.signum.indispensable.sign.SignatureResult
import at.asitplus.signum.dsl.DSLConfigureFn
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.dsl.SigningKeyConfiguration
import at.asitplus.signum.dsl.purposes

internal inline val SigningKeyConfiguration.AlgorithmSpecific.allowsSigning get() =
    when (this) {
        is PlatformSigningKeyConfigurationBase.ECConfiguration -> this.purposes.v.signing
        is PlatformSigningKeyConfigurationBase.RSAConfiguration -> this.purposes.v.signing
        else -> true
    }

internal inline val SigningKeyConfiguration.AlgorithmSpecific.allowsDecrypting get() =
    when (this) {
        is PlatformSigningKeyConfigurationBase.RSAConfiguration -> this.purposes.v.decrypting
        is SigningKeyConfiguration.RSAConfiguration -> true
        else -> false
    }

internal inline val SigningKeyConfiguration.AlgorithmSpecific.allowsKeyAgreement get() =
    when (this) {
        is PlatformSigningKeyConfigurationBase.ECConfiguration -> this.purposes.v.keyAgreement
        is SigningKeyConfiguration.ECConfiguration -> true
        else -> false
    }

/**
 * A [Signer] returned by a persistent platform signing provider. In addition to the plain [Signer] API, it
 * accepts a per-call signing configuration (for example, the unlock prompt to show), and may be authenticated ahead
 * of time.
 *
 * @param SigningConfiguration the per-call signing configuration accepted by [sign] and [trySetupUninterruptedSigning]
 * @param AttestationT the attestation type exposed by this signer
 */
interface PlatformSigningProviderSigner
    <SigningConfiguration: PlatformSigningProviderSignerSigningConfigurationBase, AttestationT: Attestation>
    : Signer.WithAlias, Signer.Attestable<AttestationT> {

    /**
     * Tries to authenticate this signer ahead of time, using [configure] to customize the unlock prompt.
     * Does nothing by default; see [Signer.trySetupUninterruptedSigning].
     */
    suspend fun trySetupUninterruptedSigning(configure: DSLConfigureFn<SigningConfiguration> = null) {}
    override suspend fun trySetupUninterruptedSigning() = trySetupUninterruptedSigning(null)

    /** Signs [data], using [configure] to customize this operation (for example, the unlock prompt). */
    suspend fun sign(data: SignatureInput, configure: DSLConfigureFn<SigningConfiguration> = null) : SignatureResult<*>
    suspend fun sign(data: ByteArray, configure: DSLConfigureFn<SigningConfiguration> = null) =
        sign(SignatureInput(data), configure)
    suspend fun sign(data: Sequence<ByteArray>, configure: DSLConfigureFn<SigningConfiguration> = null) =
        sign(SignatureInput(data), configure)
    override suspend fun sign(data: SignatureInput) = sign(data, null)

    /** A [PlatformSigningProviderSigner] for ECDSA keys; it additionally supports ECDH key agreement. */
    interface ECDSA
    <SigningConfiguration: PlatformSigningProviderSignerSigningConfigurationBase, AttestationT: Attestation>
        : PlatformSigningProviderSigner<SigningConfiguration, AttestationT>, at.asitplus.signum.indispensable.sign.ECDSASigner
    {
        /**
         * Performs ECDH key agreement of this signer's private key with [publicValue], using [configure] to customize
         * the unlock prompt. Fails if the key was not created for key agreement.
         */
        suspend fun keyAgreement(publicValue: KeyAgreementPublicValue.ECDH, configure: DSLConfigureFn<SigningConfiguration> = null): ByteArray
        override suspend fun keyAgreement(publicValue: KeyAgreementPublicValue.ECDH) = keyAgreement(publicValue, null)
    }
}

internal expect fun getPlatformSigningProvider(configure: DSLConfigureFn<PlatformSigningProviderConfigurationBase>): PlatformSigningProviderI<*,*,*>

/**
 * A [SigningProviderI] for the persistent storage of the current platform (Android Key Store or iOS Keychain).
 * Call [PlatformSigningProviderI.invoke] or use [PlatformSigningProvider] to obtain it in platform-agnostic code.
 * (This interface exists as a workaround for KT-71089.)
 */
interface PlatformSigningProviderI<out SignerT: PlatformSigningProviderSigner<*,*>,
        out SignerConfigT: PlatformSignerConfigurationBase,
        out KeyConfigT: PlatformSigningKeyConfigurationBase<*>>
    : SigningProviderI<SignerT, SignerConfigT, KeyConfigT> {

    companion object {
        /**
         * Obtains the signing provider of the current platform.
         *
         * @throws UnsupportedOperationException on the JVM, which has no default persistent provider
         * (use `JKSProvider` instead)
         */
        @Throws(Throwable::class)
        operator fun invoke(configure: DSLConfigureFn<PlatformSigningProviderConfigurationBase> = null) =
            getPlatformSigningProvider(configure)
    }
}
/**
 * The signing provider of the current platform, for use in platform-agnostic code: the Android Key Store on Android,
 * the Keychain on iOS. This is equivalent to [PlatformSigningProviderI.invoke] without a configuration.
 *
 * In platform-specific code, it is currently recommended to directly interface with your platform signing provider to get platform-specific functionality.
 * (Platform-specific types for `PlatformSigningProvider` are currently blocked by KT-71036.)
 *
 * @throws UnsupportedOperationException on the JVM, which has no default persistent provider (use `JKSProvider` instead)
 * @see SigningProvider
 */
val PlatformSigningProvider get() = getPlatformSigningProvider(null)

/**
 * An interface to some underlying persistent storage for private key material. Stored keys are identified by a unique string "alias" for each key.
 * You can [create signing keys][createSigningKey], [get signers for existing keys][getSignerForKey], or [delete signing keys][deleteSigningKey].
 *
 * Created keys can be configured using the [SigningKeyConfiguration] DSL.
 * Signers can be configured using the [SignerConfiguration] DSL.
 * When creating a key, the returned signer's configuration is embedded in the signing key configuration as `signer {}`.
 *
 * Use [SigningProvider] to refer to this type without its type arguments. (The type arguments exist as a workaround for KT-71089.)
 * Implementations are `JKSProvider` (JVM and Android), `AndroidKeyStoreProvider` (Android) and `IosKeychainProvider` (iOS).
 *
 * @param SignerT the type of signers returned by this provider
 * @param SignerConfigT the DSL for configuring returned signers
 * @param KeyConfigT the DSL for configuring created keys
 */
interface SigningProviderI<out SignerT: Signer.WithAlias,
        out SignerConfigT: SignerConfiguration,
        out KeyConfigT: PlatformSigningKeyConfigurationBase<*>> {
    /**
     * Creates a new key under [alias], as specified by [configure], and returns a signer for it.
     *
     * @throws NoSuchElementException if a key with this [alias] already exists
     * @throws at.asitplus.signum.UnsupportedCryptoException if the configuration cannot be satisfied, for example,
     * if hardware-backed storage is required, but unavailable
     */
    suspend fun createSigningKey(alias: String, configure: DSLConfigureFn<KeyConfigT> = null): SignerT

    /**
     * Returns a signer for the existing key stored under [alias], configured by [configure].
     *
     * @throws NoSuchElementException if there is no key with this [alias]
     */
    suspend fun getSignerForKey(alias: String, configure: DSLConfigureFn<SignerConfigT> = null): SignerT

    /** Deletes the key stored under [alias]. */
    suspend fun deleteSigningKey(alias: String)

    companion object {
        /** Obtains the signing provider of the current platform, like [PlatformSigningProviderI.invoke]. */
        fun Platform(configure: DSLConfigureFn<PlatformSigningProviderConfigurationBase> = null) =
            getPlatformSigningProvider(configure)
    }
}

/** A [SigningProviderI] with unspecified type arguments. */
typealias SigningProvider = SigningProviderI<*,*,*>
