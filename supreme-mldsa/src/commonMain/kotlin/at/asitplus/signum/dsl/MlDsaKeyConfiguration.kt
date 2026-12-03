package at.asitplus.signum.dsl

import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.supreme.installSupremeMlDsa

/** DSL configuration for an ML-DSA key. */
class MlDsaKeyConfiguration : DSL.Data() {
    /** The ML-DSA parameter set. Defaults to [MlDsaParameterSet.ML_DSA_65]. */
    var parameterSet: MlDsaParameterSet = MlDsaParameterSet.ML_DSA_65
}

/** Configuration of an ephemeral ML-DSA signer. Select it using [EphemeralSignerConfiguration.mlDsa]. */
class EphemeralMlDsaConfiguration : EphemeralSignerConfiguration.AlgorithmSpecific() {
    /** The ML-DSA parameter set. Defaults to [MlDsaParameterSet.ML_DSA_65]. */
    var parameterSet: MlDsaParameterSet = MlDsaParameterSet.ML_DSA_65
}

/** Generates an ephemeral ML-DSA key. Requires [installSupremeMlDsa]. */
val EphemeralSignerConfiguration.mlDsa
    get() = _algSpecific.option("SIGNUM_ML_DSA", ::EphemeralMlDsaConfiguration)

/**
 * Generates an ML-DSA key: `createSigningKey(alias) { mlDsa { parameterSet = ML_DSA_65 } }`.
 * Requires [installSupremeMlDsa].
 */
val PlatformSigningKeyConfigurationBase<*>.mlDsa
    get() = _algSpecific.option("SIGNUM_ML_DSA", ::MlDsaKeyConfiguration)
