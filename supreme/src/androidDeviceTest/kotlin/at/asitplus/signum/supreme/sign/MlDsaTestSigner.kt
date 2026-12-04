package at.asitplus.signum.supreme.sign

import android.content.pm.PackageManager
import androidx.test.platform.app.InstrumentationRegistry
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.supreme.sign.mldsa.isSupportedByAndroidKeystore

/**
 * On Android, ephemeral and JKS ML-DSA keys use Bouncy Castle and always work. Android Keystore ML-DSA needs Android 17
 * (API 37) and KeyMint 5 (`FEATURE_HARDWARE_KEYSTORE` version 500); the API 37 emulator has KeyMint 4.
 */
internal actual fun mlDsaUnsupportedReason(set: MlDsaParameterSet, target: SignerTarget): String? = when (target) {
    SignerTarget.EPHEMERAL, SignerTarget.JKS -> null
    SignerTarget.IOS_KEYCHAIN -> "$target does not exist on Android"
    SignerTarget.ANDROID_KEYSTORE -> {
        val packageManager = InstrumentationRegistry.getInstrumentation().targetContext.packageManager
        when {
            !set.isSupportedByAndroidKeystore() -> "Android Keystore ${set.jcaName} needs Android 17 (API 37)"
            !packageManager.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE, 500) ->
                "Android Keystore ${set.jcaName} needs KeyMint 5"
            else -> null
        }
    }
}
