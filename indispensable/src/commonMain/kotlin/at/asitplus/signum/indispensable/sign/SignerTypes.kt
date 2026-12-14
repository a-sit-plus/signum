package at.asitplus.signum.indispensable.sign

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.DSLConfigureFn
import at.asitplus.signum.dsl.InMemorySignerConfiguration
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.agree.KeyAgreementPublicValue
import at.asitplus.signum.indispensable.agree.UsableECDHPrivateValue

/** A [Signer] that signs using ECDSA. */
interface ECDSASigner : Signer, UsableECDHPrivateValue {
    override val signatureAlgorithm: EcdsaAlgorithm
    override val publicKey: EcdsaPublicKey

    override val publicValue: KeyAgreementPublicValue.ECDH get() = publicKey
}

/**
 * A [Signer] that signs using RSA.
 *
 * On iOS, RSA-PSS supports only MGF1 using the signature digest, a salt length equal to the digest output length,
 * and trailer field `1`. Other RSA-PSS parameter combinations fail as unsupported by the platform.
 */
interface RSASigner : Signer {
    override val signatureAlgorithm: RsaAlgorithm
    override val publicKey: RsaPublicKey
}

interface ExportableECDSASigner : Signer.WithExportableKey, ECDSASigner {
    @SecretExposure
    override suspend fun exportPrivateKey(): EcdsaPrivateKey.WithPublicKey
}

interface ExportableRSASigner : Signer.WithExportableKey, RSASigner {
    @SecretExposure
    override suspend fun exportPrivateKey(): RsaPrivateKey
}

suspend fun EcdsaAlgorithm.signerFor(
    privateKey: EcdsaPrivateKey.WithPublicKey,
    configure: DSLConfigureFn<InMemorySignerConfiguration> = null)
        = (this as SignatureAlgorithm).signerFor(privateKey, configure).let {
            it as? ECDSASigner ?: throw UnsupportedCryptoException("The provider's signer for $this is no ECDSASigner")
        }

val ECDSASigner.curve get() = publicKey.curve

/**
 * Creates an RSA signer for [privateKey].
 *
 * On iOS, RSA-PSS supports only MGF1 using the signature digest, a salt length equal to the digest output length,
 * and trailer field `1`.
 */
suspend fun RsaAlgorithm.signerFor(privateKey: RsaPrivateKey) =
    (this as SignatureAlgorithm).signerFor(privateKey).let {
        it as? RSASigner ?: throw UnsupportedCryptoException("The provider's signer for $this is no RSASigner")
    }
