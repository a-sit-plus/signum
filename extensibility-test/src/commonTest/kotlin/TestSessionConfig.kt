import at.asitplus.signum.supreme.sign.CursorySignatureSchemeProvider
import at.asitplus.signum.Signum
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.MatrixTestDefaults
import de.infix.testBalloon.framework.core.TestSession
import de.infix.testBalloon.framework.core.testScope
import kotlin.time.Duration.Companion.minutes

// TestBalloon's default TestScope times a test out after 60 s of real time. Concurrent suites starve sequential ones
// on small CI runners (the iOS simulator in particular), so we allow more.
class ModuleTestSession : TestSession(
    testConfig = DefaultConfiguration.testScope(isEnabled = true, timeout = 5.minutes).apply {
        MatrixTestDefaults {
            execution = ExecutionMode.Concurrent(64)
        }
    }
) {
    init {
        Signum.setDer(at.asitplus.awesn1.serialization.DER { maxNestingDepth = 80 })
        CursorySignatureSchemeProvider.install()
        Signum.Der
    }
}
