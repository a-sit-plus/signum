import at.asitplus.signum.Signum
import at.asitplus.signum.supreme.installSupremeMlDsa
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.MatrixTestDefaults
import de.infix.testBalloon.framework.core.TestSession
import de.infix.testBalloon.framework.core.testScope
import kotlin.time.Duration.Companion.minutes

// TestBalloon's default TestScope times a test out after 60 s of real time. Concurrent suites starve sequential ones
// on small CI runners (the iOS simulator in particular), so we allow more.
//Supercharge tests with concurrency!
class ModuleTestSession : TestSession(
    testConfig = DefaultConfiguration.testScope(isEnabled = true, timeout = 5.minutes).apply {
        MatrixTestDefaults { execution = ExecutionMode.Concurrent(64) }
    }
) {
    init { Signum.Der }
    // Supreme's common signer tests include ML-DSA (TestSuites.ML_DSA), implemented by supreme-mldsa, a test dependency
    // of this module. Its providers must be installed before any suite runs, as Supreme itself does not know ML-DSA.
    init { Signum.installSupremeMlDsa() }
}
