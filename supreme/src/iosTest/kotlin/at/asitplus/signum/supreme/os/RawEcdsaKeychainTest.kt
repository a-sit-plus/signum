package at.asitplus.signum.supreme.os

import at.asitplus.signum.dsl.DISCOURAGED
import at.asitplus.signum.dsl.FeaturePreference
import at.asitplus.signum.dsl.REQUIRED
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.hardware
import at.asitplus.signum.dsl.signer
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.supreme.azString
import at.asitplus.signum.supreme.sign.rawEcdsaFixtures
import at.asitplus.signum.supreme.sign.rawEcdsaSigningTests
import at.asitplus.testballoon.matrix.matrixSuite
import de.infix.testBalloon.framework.core.TestConfig
import de.infix.testBalloon.framework.core.disable
import platform.Foundation.NSProcessInfo
import kotlin.random.Random

/**
 * Where the Keychain keeps the key, and whether the test signs with the signer that created the key or with one
 * reloaded from the Keychain (which restores the digest-less configuration from the key's stored metadata).
 */
private class KeychainBacking(val name: String, val secureEnclave: FeaturePreference, val reload: Boolean)

private val keychainBackings = listOf(
    KeychainBacking("Keychain", DISCOURAGED, reload = false),
    KeychainBacking("Keychain, reloaded", DISCOURAGED, reload = true),
    KeychainBacking("Secure Enclave", REQUIRED, reload = false),
)

private val isSimulator get() = NSProcessInfo.processInfo.environment["SIMULATOR_UDID"] != null

/** Why [backing] cannot hold a key on [curve] here, or `null` if it can. */
private fun skipReason(backing: KeychainBacking, curve: ECCurve): String? = when {
    backing.secureEnclave != REQUIRED -> null
    isSimulator -> "the simulator has no Secure Enclave"
    curve != ECCurve.SECP_256_R_1 -> "the Secure Enclave supports EC keys on P-256 only"
    else -> null
}

/**
 * Raw ECDSA with iOS Keychain keys, checked against the Bouncy Castle-anchored reference verifier. iOS has no raw
 * ECDSA algorithm, so Supreme signs the zero-padded input with the pre-hashed algorithm of the curve's native digest;
 * these tests show that this is the raw ECDSA operation, also in the Secure Enclave on a device.
 */
val RawEcdsaKeychainTest by matrixSuite {
    keychainBackings.asData(nameFn = { it.name }) - { backing ->
        rawEcdsaFixtures.asData(nameFn = { it.curve.name }) - { key ->
            val reason = skipReason(backing, key.curve)
            if (reason != null) test("skipped: $reason", testConfig = TestConfig.disable()) {}
            else "signs raw, not hashed" - {
                rawEcdsaSigningTests(key.curve) { check ->
                    val alias = Random.azString(32)
                    try {
                        val created = IosKeychainProvider.createSigningKey(alias) {
                            ec { curve = key.curve; digests = setOf(null) }
                            hardware { this.backing = backing.secureEnclave }
                            signer { ec { digest = null } }
                        }
                        val signer: Signer = if (backing.reload) IosKeychainProvider.getSignerForKey(alias) else created
                        check(signer)
                    } finally {
                        IosKeychainProvider.deleteSigningKey(alias)
                    }
                }
            }
        }
    }
}
