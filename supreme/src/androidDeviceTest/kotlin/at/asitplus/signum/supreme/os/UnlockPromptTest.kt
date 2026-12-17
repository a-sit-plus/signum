package at.asitplus.signum.supreme.os

import android.os.Build
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_WEAK
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import at.asitplus.signum.dsl.AndroidUnlockPromptConfiguration
import at.asitplus.signum.dsl.DSL
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

private class KeyCase(val name: String, val apiLevel: Int, val type: Int, val everyUse: Boolean, val expected: Int)

private val biometry = KeyProperties.AUTH_BIOMETRIC_STRONG
private val deviceLock = KeyProperties.AUTH_DEVICE_CREDENTIAL

private fun promptFor(authenticators: Int, configure: AndroidUnlockPromptConfiguration.() -> Unit = {}) =
    promptInfo(DSL.ConfigStack(DSL.resolve(::AndroidUnlockPromptConfiguration, configure)), authenticators)

/** What the unlock prompt offers. Showing it and unlocking a key takes a person, so that part stays untested. */
val UnlockPromptTest by matrixSuite {
    "A key is unlocked by" - {
        listOf(
            KeyCase("biometry", 30, biometry, true, BIOMETRIC_STRONG),
            KeyCase("device lock", 30, deviceLock, true, DEVICE_CREDENTIAL),
            KeyCase("both", 30, biometry or deviceLock, true, BIOMETRIC_STRONG or DEVICE_CREDENTIAL),
            KeyCase("biometry, every use, API 29", 29, 0, true, BIOMETRIC_STRONG),
            KeyCase("both, API 29", 29, 0, false, BIOMETRIC_WEAK or DEVICE_CREDENTIAL),
            KeyCase("both, API 27", 27, 0, false, BIOMETRIC_STRONG or DEVICE_CREDENTIAL),
        ).asData(nameFn = { it.name }) test {
            unlockAuthenticators(it.apiLevel, it.type, it.everyUse) shouldBe it.expected
        }
    }
    "The prompt" - {
        "has a cancel button for biometry" { promptFor(BIOMETRIC_STRONG) { cancelText = "No" }.negativeButtonText shouldBe "No" }
        "offers the device lock, whatever the cancel text" - {
            val offered = if (Build.VERSION.SDK_INT in 28..29) BIOMETRIC_WEAK or DEVICE_CREDENTIAL else BIOMETRIC_STRONG or DEVICE_CREDENTIAL
            listOf(null, "", "No").asData(nameFn = { if (it == null) "unset" else "'$it'" }) test { text ->
                promptFor(offered) { text?.let { cancelText = it } }.allowedAuthenticators shouldBe offered
            }
        }
        "lets the configuration narrow the choice" {
            promptFor(BIOMETRIC_STRONG or DEVICE_CREDENTIAL) { allowedAuthenticators = BIOMETRIC_STRONG }
                .allowedAuthenticators shouldBe BIOMETRIC_STRONG
        }
    }
}
