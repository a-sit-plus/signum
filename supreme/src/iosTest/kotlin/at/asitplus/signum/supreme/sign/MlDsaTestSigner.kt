package at.asitplus.signum.supreme.sign

import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.supreme.sign.mldsa.isSupportedByCryptoKit

/**
 * On iOS, ML-DSA (ephemeral and Keychain keys) needs CryptoKit's ML-DSA, i.e. iOS 26. Keychain keys use the
 * Secure Enclave where available and fall back to software keys otherwise (the default backing is `PREFERRED`).
 */
internal actual fun mlDsaUnsupportedReason(set: MlDsaParameterSet, target: SignerTarget): String? = when (target) {
    SignerTarget.EPHEMERAL, SignerTarget.IOS_KEYCHAIN ->
        if (set.isSupportedByCryptoKit(secureEnclave = false)) null else "CryptoKit ${set.jcaName} needs iOS 26"
    SignerTarget.JKS, SignerTarget.ANDROID_KEYSTORE -> "$target does not exist on iOS"
}
