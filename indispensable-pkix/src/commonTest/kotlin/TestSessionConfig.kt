import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.pki.installPkix
import de.infix.testBalloon.framework.core.TestSession
import de.infix.testBalloon.framework.core.testScope
import kotlin.time.Duration.Companion.minutes

// TestBalloon's default TestScope times a test out after 60 s of real time. Concurrent suites starve sequential ones
// on small CI runners (the iOS simulator in particular), so we allow more.
class ModuleTestSession : TestSession(testConfig = DefaultConfiguration.testScope(isEnabled = true, timeout = 5.minutes)) {
    init {
        Signum.installPkix()
    }
}
