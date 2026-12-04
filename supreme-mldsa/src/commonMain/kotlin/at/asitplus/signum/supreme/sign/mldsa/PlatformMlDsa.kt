package at.asitplus.signum.supreme.sign.mldsa

import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm

internal expect fun installPlatformMlDsa()

internal fun MlDsaSignatureAlgorithm.requireMatchingKey(key: PublicKey): MlDsaPublicKey {
    require(key is MlDsaPublicKey) { "$this requires an ML-DSA key, got ${key::class.simpleName}" }
    require(key.parameterSet == parameterSet) { "$this cannot be used with a ${key.parameterSet.jcaName} key" }
    return key
}

internal fun MlDsaSignatureAlgorithm.requireValidSignature(signature: Signature): MlDsaSignature {
    if (signature !is MlDsaSignature || signature.rawBytes.size.toUInt() != parameterSet.signatureLength.bytes)
        throw InvalidSignature("Expected a ${parameterSet.signatureLength.bytes}-byte ${parameterSet.jcaName} signature")
    return signature
}
