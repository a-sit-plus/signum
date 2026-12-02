package at.asitplus.signum.supreme.agree

import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.agree.KeyAgreementPrivateValue
import at.asitplus.signum.indispensable.agree.UsableECDHPrivateValue
import at.asitplus.signum.indispensable.sign.Signer

/**
 * Generates an ephemeral ECDH private value on the provided [curve].
 *
 * Providers that cannot perform key agreement may decline before generating a key.
 * @throws IllegalStateException if the selected provider returns a signer without key agreement support
 */
suspend fun KeyAgreementPrivateValue.ECDH.Companion.Ephemeral(curve: ECCurve = ECCurve.SECP_256_R_1)
        : KeyAgreementPrivateValue.ECDH {
    val signer = Signer.Ephemeral {
        keyAgreement = true
        ec { this.curve = curve }
    }
    check(signer is UsableECDHPrivateValue) { "Selected signer does not support ECDH key agreement" }
    return signer
}
