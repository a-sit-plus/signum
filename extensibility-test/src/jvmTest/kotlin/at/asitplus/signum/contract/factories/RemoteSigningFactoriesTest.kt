package at.asitplus.signum.contract.factories

import at.asitplus.testballoon.matrix.matrixSuite

private val factories = listOf("makeEphemeralSigner", "createSignerForKey", "verifierFor")
private val signerFactories = listOf("makeEphemeralSigner", "createSignerForKey")

private fun runScenario(method: String, vararg arguments: String) =
    runIsolated(FactoryScenarios::class.java, method, *arguments)

val RemoteSigningFactoriesTest by matrixSuite {
    for (factory in factories) {
        test("$factory awaits a held remote request without blocking the calling thread") {
            runScenario("factoryAwaitsRemoteWorkWithoutBlocking", factory)
        }
        test("$factory selects a slow newer remote provider over a fast older one") {
            runScenario("slowRemoteFactoryIsStillSelected", factory)
        }
    }

    test("a selected remote verifier accepts a valid signature") {
        runScenario("remoteVerifierAcceptsValidSignature")
    }
    test("a selected remote verifier reports tampered data and a foreign signature as InvalidSignature") {
        runScenario("remoteVerifierRejectsWithInvalidSignature")
    }
    test("a selected built-in verifier reports a mismatching signature as InvalidSignature") {
        runScenario("builtInVerifierRejectsWithInvalidSignature")
    }
    test("a remote signature verifies with the built-in verifier and vice versa") {
        runScenario("remoteAndBuiltInInteroperate")
    }

    for (factory in factories) {
        for (outage in listOf("connectionRefused", "http503", "malformedAnswer")) {
            test("$factory falls back to the built-in provider on a remote $outage") {
                runScenario("outageFallsBackToBuiltIn", factory, outage)
            }
        }
    }
    test("outages of the newer HSM in all three factories let the older HSM serve") {
        runScenario("newerHsmOutageFailsOverToOlder")
    }
    for (factory in signerFactories) {
        test("$factory keeps the outage as a suppressed failure when no provider is left") {
            runScenario("outageIsCollectedWhenLookupIsExhausted", factory)
        }
    }

    for (factory in signerFactories) {
        for (declineBy in listOf("null", "exception")) {
            for (undo in listOf(true, false)) {
                test("$factory: a provider that creates a remote key and declines by $declineBy " +
                        (if (undo) "after undoing it leaves the HSM clean" else "without undoing it leaves the key behind") +
                        "; the next provider gets the same request") {
                    runScenario("declineAfterRemoteKeyCreation", factory, declineBy, undo.toString())
                }
            }
        }
    }
    for (rollback in listOf(true, false)) {
        test("a mismatched remote key is ${if (rollback) "deleted with" else "left behind without"} provider rollback; the older remote serves") {
            runScenario("mismatchedRemoteKeyIsLeftOnlyWithoutRollback", rollback.toString())
        }
    }
}
