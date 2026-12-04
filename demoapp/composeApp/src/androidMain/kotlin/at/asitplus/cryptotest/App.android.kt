package at.asitplus.cryptotest

import android.app.Application
import android.content.pm.PackageManager
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.fragment.app.FragmentActivity
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.supreme.os.PlatformSigningProvider
import at.asitplus.signum.supreme.os.SigningProvider
import at.asitplus.signum.supreme.sign.mldsa.isSupportedByAndroidKeystore

actual val Provider: SigningProvider = PlatformSigningProvider

/** Android Keystore ML-DSA needs Android 17, and Keystore forwards it to KeyMint, which must be version 5 or later. */
actual fun mlDsaUnsupportedReason(parameterSet: MlDsaParameterSet): String? = when {
    !parameterSet.isSupportedByAndroidKeystore() -> "needs Android 17"
    !AndroidApp.instance.packageManager.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE, 500) -> "needs KeyMint 5"
    else -> null
}

class AndroidApp : Application() {
    override fun onCreate() {
        super.onCreate()
        instance = this
    }

    companion object {
        lateinit var instance: AndroidApp
            private set
    }
}

class AppActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            App()
        }
    }
}
