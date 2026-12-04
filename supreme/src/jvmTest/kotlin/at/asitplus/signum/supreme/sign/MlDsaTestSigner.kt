package at.asitplus.signum.supreme.sign

import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet

/** On the JVM, Supreme ML-DSA supports ephemeral and JKS keys (Bouncy Castle); the other targets do not exist here. */
internal actual fun mlDsaUnsupportedReason(set: MlDsaParameterSet, target: SignerTarget): String? = when (target) {
    SignerTarget.EPHEMERAL, SignerTarget.JKS -> null
    SignerTarget.ANDROID_KEYSTORE, SignerTarget.IOS_KEYCHAIN -> "$target does not exist on the JVM"
}
