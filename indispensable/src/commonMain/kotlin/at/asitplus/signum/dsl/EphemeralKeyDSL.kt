package at.asitplus.signum.dsl

/** Configuration of an in-memory signer, passed to every [at.asitplus.signum.indispensable.sign.InMemoryKeysProvider]. */
open class InMemorySignerConfiguration: DSL.Data() {
    /**
     * Whether the signer must also perform ECDH key agreement, i.e. be a
     * [at.asitplus.signum.indispensable.agree.UsableECDHPrivateValue]. Defaults to `false`.
     *
     * Signum sets this for ephemeral ECDH values and for key agreement with a private key. A provider that cannot
     * return such a signer must decline (return `null`) **before** generating or importing a key. A provider that
     * returns a signer without key agreement support for such a request fails the call with
     * [at.asitplus.signum.ProviderOperationFailed]; no other provider is consulted.
     */
    var keyAgreement: Boolean = false
}
val InMemorySignerConfiguration.jvm get() =
    childOrDefault("JVM", ::JVMEphemeralConfiguration)
class EphemeralSignerConfiguration: InMemorySignerConfiguration() {
    val _algSpecific = subclassOf<AlgorithmSpecific>("ALG_SPECIFIC_CONFIG")
    abstract class AlgorithmSpecific : DSL.Data()
}
