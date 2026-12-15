package at.asitplus.signum.supreme.os

import android.content.pm.PackageManager
import androidx.test.platform.app.InstrumentationRegistry
import at.asitplus.signum.dsl.DISCOURAGED
import at.asitplus.signum.dsl.FeaturePreference
import at.asitplus.signum.dsl.REQUIRED
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.hardware
import at.asitplus.signum.dsl.signer
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.supreme.sign.rawEcdsaFixtures
import at.asitplus.signum.supreme.sign.rawEcdsaSigningTests
import at.asitplus.testballoon.matrix.matrixSuite
import de.infix.testBalloon.framework.core.TestConfig
import de.infix.testBalloon.framework.core.disable
import io.kotest.matchers.shouldBe
import java.util.UUID

/** Where the Keystore keeps the key: its default security level, or StrongBox. */
private class KeystoreBacking(val name: String, val strongBox: FeaturePreference)

private val keystoreBackings = listOf(KeystoreBacking("default", DISCOURAGED), KeystoreBacking("StrongBox", REQUIRED))

private val hasStrongBox: Boolean
    get() = !isEmulator && InstrumentationRegistry.getInstrumentation().targetContext.packageManager
        .hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

/** Why [backing] cannot hold a key on [curve] on this device, or `null` if it can. */
private fun skipReason(backing: KeystoreBacking, curve: ECCurve): String? = when {
    backing.strongBox != REQUIRED -> null
    !hasStrongBox -> "this device has no StrongBox"
    curve != ECCurve.SECP_256_R_1 -> "StrongBox guarantees EC keys on P-256 only"
    else -> null
}

/**
 * Raw ECDSA (`DIGEST_NONE`) with Android Keystore keys, checked against the Bouncy Castle-anchored reference verifier.
 * On a device with StrongBox (a Pixel, for instance), this covers StrongBox too; elsewhere those tests are skipped.
 */
val RawEcdsaKeystoreTest by matrixSuite {
    keystoreBackings.asData(nameFn = { it.name }) - { backing ->
        rawEcdsaFixtures.asData(nameFn = { it.curve.name }) - { key ->
            val reason = skipReason(backing, key.curve)
            if (reason != null) test("skipped: $reason", testConfig = TestConfig.disable()) {}
            else "signs raw, not hashed" - {
                rawEcdsaSigningTests(key.curve) { check ->
                    val alias = "signum-raw-ecdsa-${UUID.randomUUID()}"
                    try {
                        val signer = AndroidKeyStoreProvider.createSigningKey(alias) {
                            ec { curve = key.curve; digests = setOf(null) }
                            hardware { strongBox = backing.strongBox }
                            signer { ec { digest = null } }
                        }
                        signer.isStrongBoxBacked shouldBe (backing.strongBox == REQUIRED)
                        check(signer)
                    } finally {
                        AndroidKeyStoreProvider.deleteSigningKey(alias)
                    }
                }
            }
        }
    }
}
