package at.asitplus.signum.contract.failover

import at.asitplus.signum.test.isolatedScenario
import at.asitplus.testballoon.matrix.matrixSuite

// Every behaviour runs in a fresh class loader (see FailoverScenarios), so that registrations never leak between tests.

private val outageKinds = listOf("http503", "http500", "connectionRefused", "malformedAnswer", "transportException")
private val remoteOperations = listOf("digest", "keyGeneration", "verifierLookup")

private fun scenario(method: String, vararg arguments: String) =
    isolatedScenario(FailoverScenarios::class.java, method, *arguments)

val ProviderLookupOrderTest by matrixSuite {
    test("the newest provider serves the request and older providers are not consulted") {
        scenario("newestWinsAlone")
    }
    test("a healthy newest remote HSM serves digests, key generation and verifiers without contacting the older one") {
        scenario("healthyNewestHsmServesEverything")
    }
    test("lookup walks the providers newest first until one answers") {
        scenario("lookupWalksNewestFirst")
    }
    test("when every provider returns null, each one is consulted once, newest first, before lookup throws") {
        scenario("allNullConsultsEveryProviderOnce")
    }
    test("a null result lets the next older provider try the same request") {
        scenario("nullHandsSameRequestToOlder")
    }
    test("a remote HSM that does not offer an operation declines and the older HSM serves it") {
        scenario("notOfferedFallsThrough")
    }
    test("a remote HSM that does not support the key's curve declines verification and the older HSM serves it") {
        scenario("unsupportedCurveFallsThrough")
    }
    test("a late decline after the HSM took the request falls through to the older HSM") {
        scenario("lateDeclineFallsThrough", "false")
    }
    test("throwing UnsupportedCryptoException declines like null and the older provider serves") {
        scenario("unsupportedExceptionDeclines")
    }
    test("a late decline thrown as UnsupportedCryptoException falls through to the older HSM") {
        scenario("lateDeclineFallsThrough", "true")
    }
}

val ProviderOutageFailoverTest by matrixSuite {
    for (operation in remoteOperations) for (kind in outageKinds) {
        test("outage of the newest HSM ($kind) during $operation falls through to the older HSM") {
            scenario("outageFailsOver", operation, kind)
        }
    }
    for (operation in remoteOperations) {
        test("when every remote HSM is down during $operation, the built-in provider serves") {
            scenario("allHsmsDownBuiltInServes", operation)
        }
    }
    for (operation in remoteOperations) {
        test("when every remote HSM is down during $operation and nothing else can help, both outages are collected") {
            scenario("exhaustionCollectsHsmOutages", operation)
        }
    }
    test("when every provider declines, lookup throws one exception that reports each failure and suppresses the originals") {
        scenario("exhaustionCollectsEveryFailure")
    }
    test("a request that no provider understands throws UnsupportedCryptoException without contacting any HSM") {
        scenario("unknownRequestExhausts")
    }
}

val ProviderInstallationOrderTest by matrixSuite {
    test("an operation override registered after installing Supreme wins over the built-in") {
        scenario("overrideAfterSupremeWins")
    }
    test("installing Supreme after registering an operation override lets the built-in win") {
        scenario("supremeAfterOverrideBuiltInWins")
    }
    test("a format override registered after installing Indispensable wins over the built-in") {
        scenario("formatOverrideAfterInstallWins")
    }
    test("lazy installation after registering a format override lets the built-in win") {
        scenario("lazyInstallAfterFormatOverrideBuiltInWins")
    }
    test("installing Supreme again does not re-register built-ins on top of an operation override") {
        scenario("repeatedSupremeInstallIsIdempotent")
    }
    test("installing Indispensable again does not re-register built-ins on top of a format override") {
        scenario("repeatedIndispensableInstallIsIdempotent")
    }
    test("an operation provider registered after earlier lookups takes precedence on the next lookup") {
        scenario("lateOperationRegistrationTakesPrecedence")
    }
    test("a format provider registered after earlier lookups takes precedence on the next lookup") {
        scenario("lateFormatRegistrationTakesPrecedence")
    }
}
