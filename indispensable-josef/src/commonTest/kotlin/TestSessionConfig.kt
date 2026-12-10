import at.asitplus.signum.Signum
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.MatrixTestDefaults
import de.infix.testBalloon.framework.core.TestSession
import de.infix.testBalloon.framework.core.testScope
import kotlin.time.Duration.Companion.minutes
import org.kotlincrypto.random.CryptoRand
import org.kotlincrypto.random.DelicateCryptoRandApi
import kotlin.random.Random

// TestBalloon's default TestScope times a test out after 60 s of real time. Concurrent suites starve sequential ones
// on small CI runners (the iOS simulator in particular), so we allow more.
//Supercharge tests with concurrency!
class ModuleTestSession : TestSession(
    testConfig = DefaultConfiguration.testScope(isEnabled = true, timeout = 5.minutes).apply {
        MatrixTestDefaults { execution = ExecutionMode.Concurrent(64) }
    }
){
    init { Signum.Der }
}

// CryptRand != Random, see https://github.com/KotlinCrypto/random/issues/50
@OptIn(DelicateCryptoRandApi::class)
object InsecureRandom : CryptoRand() {
    override fun nextBytes(buf: ByteArray) = Random.nextBytes(buf)
    fun nextBytes(n: Int) = ByteArray(n).also { nextBytes(it) }
}
