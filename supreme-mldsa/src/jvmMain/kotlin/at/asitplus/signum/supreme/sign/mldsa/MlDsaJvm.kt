package at.asitplus.signum.supreme.sign.mldsa

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.supreme.os.JavaKeyStoreOperationsProvider

internal actual fun installPlatformMlDsa() {
    installJcaMlDsa()
    ServiceLoader.register<JavaKeyStoreOperationsProvider>(MlDsaJksOperations)
}
