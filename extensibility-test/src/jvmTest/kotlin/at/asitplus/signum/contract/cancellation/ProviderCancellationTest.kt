package at.asitplus.signum.contract.cancellation

import at.asitplus.signum.test.isolatedScenario
import at.asitplus.testballoon.matrix.matrixSuite
import java.util.concurrent.ExecutionException
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit.SECONDS
import java.util.concurrent.TimeoutException

val ProviderCancellationTest by matrixSuite {
    for (op in Operation.entries) for (kind in ThrownKind.entries) {
        // after the input iterator was obtained, a non-fatal failure ends the operation (streaming rule, tested elsewhere)
        if (!kind.fatal && op.afterInputIterator) continue
        val name = if (kind.fatal) "${op.label}: ${kind.label} thrown by a provider stops lookup and propagates unchanged"
        else "${op.label}: ${kind.label} thrown by a provider lets the next provider serve"
        test(name) { runScenario("providerThrows", op.name, kind.name) }
    }
    for (op in Operation.entries) for (ownsDeadline in listOf(false, true)) {
        val provider = if (ownsDeadline) "a provider with its own translated deadline" else "a provider"
        test("${op.label}: cancelling the caller while $provider waits for the HSM abandons the request without failover") {
            runScenario("callerCancelledInFlight", op.name, ownsDeadline.toString())
        }
    }
    for (op in Operation.entries) {
        test("${op.label}: the caller's own deadline expiring while a provider with a longer translated deadline waits propagates as cancellation without failover") {
            runScenario("callerDeadlineBeatsProviderDeadline", op.name)
        }
    }
}

val ProviderDeadlineTest by matrixSuite {
    for (op in Operation.beforeInput) {
        test("${op.label}: an expired provider deadline turned into an ordinary failure fails over to the next provider") {
            runScenario("translatedProviderDeadlineFailsOver", op.name)
        }
        test("${op.label}: a leaked provider timeout stops lookup and reaches the caller as cancellation") {
            runScenario("leakedProviderDeadlineStopsLookup", op.name)
        }
        test("${op.label}: a leaked provider timeout ends a launched caller silently while its parent stays active") {
            runScenario("leakedProviderDeadlineEndsCallerSilently", op.name)
        }
    }
    test("digest: a provider deadline under withTimeoutOrNull, thrown as an ordinary failure once elapsed, fails over to the next provider") {
        runScenario("withTimeoutOrNullDeadlineFailsOver")
    }
}

val ProviderFailureDiagnosticsTest by matrixSuite {
    test("exhausted lookup reports every provider's failure message and keeps the failures as suppressed exceptions") {
        runScenario("exhaustedLookupReportsProviderFailures")
    }
    test("an elapsed provider deadline reaches the caller unchanged in the exhaustion diagnostic") {
        runScenario("translatedDeadlineReachesDiagnostics")
    }
}

/** Runs a [CancellationScenarios] method in a fresh registry on a daemon thread, bounded so that a hang fails. */
private fun runScenario(method: String, vararg arguments: String) {
    val task = FutureTask { isolatedScenario(CancellationScenarios::class.java, method, *arguments) }
    Thread(task, "$method${arguments.toList()}").apply { isDaemon = true }.start()
    try {
        task.get(60, SECONDS)
    } catch (failure: TimeoutException) {
        throw AssertionError("$method ${arguments.toList()} did not finish within 60 s", failure)
    } catch (failure: ExecutionException) {
        throw failure.cause ?: failure
    } finally {
        val _ = task.cancel(true)
    }
}
