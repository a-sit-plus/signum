package at.asitplus.signum.supreme.agree

import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.agree.KeyAgreementPrivateValue
import at.asitplus.signum.indispensable.agree.UsableECDHPrivateValue
import at.asitplus.signum.indispensable.sign.Signer

/**
 * Generates an ephemeral ECDH private value on the provided [curve].
 *
 * The request carries the ECDH intent ([at.asitplus.signum.dsl.InMemorySignerConfiguration.keyAgreement]), so
 * providers that cannot perform key agreement decline before generating a key. A provider that nevertheless returns a
 * key without key agreement support fails the call with [at.asitplus.signum.ProviderOperationFailed].
 * @throws at.asitplus.signum.UnsupportedCryptoException if no provider supports ECDH on [curve]
 * @throws at.asitplus.signum.ProviderOperationFailed if the selected provider fails
 */
suspend fun KeyAgreementPrivateValue.ECDH.Companion.Ephemeral(curve: ECCurve = ECCurve.SECP_256_R_1)
        : KeyAgreementPrivateValue.ECDH =
    Signer.Ephemeral { keyAgreement = true; ec { this.curve = curve } } as UsableECDHPrivateValue
