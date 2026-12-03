package at.asitplus.signum.dsl

import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.supreme.installSupremeMlDsa

/** DSL configuration for an ML-DSA key. */
class MlDsaKeyConfiguration : DSL.Data() {
    /** The ML-DSA parameter set. Defaults to [MlDsaParameterSet.ML_DSA_65]. */
    var parameterSet: MlDsaParameterSet = MlDsaParameterSet.ML_DSA_65
}

/**
 * Generates an ML-DSA key: `createSigningKey(alias) { mlDsa { parameterSet = ML_DSA_65 } }`.
 * Requires [installSupremeMlDsa].
 */
val PlatformSigningKeyConfigurationBase<*>.mlDsa
    get() = _algSpecific.option("WARDEN_ML_DSA", ::MlDsaKeyConfiguration)
