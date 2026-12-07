package at.asitplus.cryptotest

import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.supreme.os.PlatformSigningProvider
import at.asitplus.signum.supreme.os.SigningProvider
import at.asitplus.signum.supreme.sign.mldsa.isSupportedByCryptoKit

actual val Provider: SigningProvider = PlatformSigningProvider

/** Keychain ML-DSA keys are CryptoKit keys, which need iOS 26. */
actual fun mlDsaUnsupportedReason(parameterSet: MlDsaParameterSet): String? =
    if (parameterSet.isSupportedByCryptoKit(secureEnclave = false)) null else "needs iOS 26"
