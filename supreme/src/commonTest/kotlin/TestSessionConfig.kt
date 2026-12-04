import at.asitplus.signum.Signum
import at.asitplus.signum.supreme.installSupremeMlDsa
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.MatrixTestDefaults
import de.infix.testBalloon.framework.core.TestSession

//Supercharge tests with concurrency!
class ModuleTestSession : TestSession(
    testConfig = DefaultConfiguration.apply {
        MatrixTestDefaults { execution = ExecutionMode.Concurrent(64) }
    }
) {
    init { Signum.Der }
    // Supreme's common signer tests include ML-DSA (TestSuites.ML_DSA), implemented by supreme-mldsa, a test dependency
    // of this module. Its providers must be installed before any suite runs, as Supreme itself does not know ML-DSA.
    init { Signum.installSupremeMlDsa() }
}
