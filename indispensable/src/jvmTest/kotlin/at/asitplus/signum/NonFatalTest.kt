package at.asitplus.signum

import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe
import kotlin.coroutines.cancellation.CancellationException

val NonFatalTest by testSuite {
    test("only recoverable failures become results") {
        val recoverable = IllegalArgumentException("invalid input")
        runCatchingNonFatal { throw recoverable }.exceptionOrNull() shouldBe recoverable

        val cancelled = CancellationException("cancelled")
        runCatching { runCatchingNonFatal { throw cancelled } }.exceptionOrNull() shouldBe cancelled

        val interrupted = InterruptedException("interrupted")
        runCatching { runCatchingNonFatal { throw interrupted } }.exceptionOrNull() shouldBe interrupted
    }
}
