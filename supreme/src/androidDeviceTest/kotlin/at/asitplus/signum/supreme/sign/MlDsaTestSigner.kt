package at.asitplus.signum.supreme.sign

import android.content.pm.PackageManager
import androidx.test.platform.app.InstrumentationRegistry
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.REQUIRED
import at.asitplus.signum.dsl.hardware
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.supreme.os.AndroidKeyStoreProvider
import at.asitplus.signum.supreme.sign.mldsa.isSupportedByAndroidKeystore
import io.kotest.assertions.throwables.shouldThrow
import java.util.UUID

internal actual suspend fun withMlDsaTestSigner(
    set: MlDsaParameterSet,
    block: suspend (Signer, suspend () -> Signer) -> Unit,
) {
    val alias = "signum-mldsa-${UUID.randomUUID()}"
    val packageManager = InstrumentationRegistry.getInstrumentation().targetContext.packageManager
    val createSigner = suspend {
        AndroidKeyStoreProvider.createSigningKey(alias) {
            mlDsa { parameterSet = set }
            hardware { backing = REQUIRED }
        }
    }
    if (!set.isSupportedByAndroidKeystore() ||
        !packageManager.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE, 500)
    ) {
        shouldThrow<UnsupportedCryptoException> { createSigner() }
        shouldThrow<NoSuchElementException> { AndroidKeyStoreProvider.getSignerForKey(alias) }
        return
    }

    val signer = createSigner()
    try {
        block(signer) { AndroidKeyStoreProvider.getSignerForKey(alias) }
    } finally {
        AndroidKeyStoreProvider.deleteSigningKey(alias)
    }
}
