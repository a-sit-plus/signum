package at.asitplus.cryptotest

import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.supreme.os.JKSProvider
import at.asitplus.signum.supreme.os.SigningProvider

actual val Provider: SigningProvider = JKSProvider.Ephemeral()

/** The JVM key store signs ML-DSA with Bouncy Castle, so every parameter set works. */
actual fun mlDsaUnsupportedReason(parameterSet: MlDsaParameterSet): String? = null

fun main() = application {
    Window(onCloseRequest = ::exitApplication, title = "Supreme Demo") {
        App()
    }
}