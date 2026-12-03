package at.asitplus.signum.supreme.sign

import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet

internal actual suspend fun withMlDsaTestSigner(
    set: MlDsaParameterSet,
    block: suspend (Signer, suspend () -> Signer) -> Unit,
) = withEphemeralMlDsaTestSigner(set, block)
