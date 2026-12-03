package at.asitplus.signum.contract.factories

import at.asitplus.testballoon.matrix.matrixSuite

private fun runScenario(method: String, vararg arguments: String) =
    runIsolated(KeyStoreScenarios::class.java, method, *arguments)

val RemoteKeyStoreTest by matrixSuite {
    test("an HSM-backed JKS operations provider creates the key, and JKS takes the public key from the stored certificate") {
        runScenario("hsmBackedKeyIsCreatedStoredAndLoaded")
    }
    for (how in listOf("null", "failure")) {
        test("JKS key creation falls through to the next operations provider on $how") {
            runScenario("declinedKeyCreationFallsThrough", how)
        }
    }
    test("JKS signer resolution falls through to the next operations provider on failure") {
        runScenario("failedSignerResolutionFallsThrough")
    }
    for (stage in listOf("generate", "supports")) {
        test("the alias is absent while key creation is held at remote $stage") {
            runScenario("aliasIsAbsentUntilCreationCompletes", stage)
        }
    }
    for (stage in listOf("createKeyPair", "getJKSSigner")) {
        test("no alias is published when $stage fails in every operations provider") {
            runScenario("noAliasWhenNoProviderCompletes", stage)
        }
    }
    for (rollback in listOf(true, false)) {
        test("a JKS provider that fails after creating a remote key ${if (rollback) "and undoes it leaves the HSM clean" else "without undoing it leaves the key behind"}; the next provider gets the same request") {
            runScenario("jksDeclineAfterRemoteKeyCreation", rollback.toString())
        }
    }
    test("a store used through SigningProvider owns its aliases and creates keys through its own operations providers") {
        runScenario("concreteStoreOwnsItsAliases")
    }
    test("a store consults its operations providers newest first, a decline falling through") {
        runScenario("storeConsultsItsProvidersNewestFirst")
    }
}
