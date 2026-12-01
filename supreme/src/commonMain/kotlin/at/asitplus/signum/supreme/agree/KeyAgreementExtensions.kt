package at.asitplus.signum.supreme.agree

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.dsl.DSL
import at.asitplus.signum.dsl.EphemeralSignerConfiguration
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.agree.KeyAgreementPrivateValue
import at.asitplus.signum.indispensable.agree.UsableECDHPrivateValue
import at.asitplus.signum.indispensable.sign.InMemoryKeysProvider

/**
 * Generates an ephemeral ECDH private value on the provided [curve].
 *
 * Only providers whose ephemeral key can actually perform key agreement ([UsableECDHPrivateValue]) are selected;
 * a provider returning a signing-only key is skipped in favour of later providers.
 */
suspend fun KeyAgreementPrivateValue.ECDH.Companion.Ephemeral(curve: ECCurve = ECCurve.SECP_256_R_1)
        : KeyAgreementPrivateValue.ECDH =
    ServiceLoader.load<InMemoryKeysProvider>()
        .get(DSL.resolve(::EphemeralSignerConfiguration) { ec { this.curve = curve } }) {
            makeEphemeralSigner(it) as? UsableECDHPrivateValue
        }
