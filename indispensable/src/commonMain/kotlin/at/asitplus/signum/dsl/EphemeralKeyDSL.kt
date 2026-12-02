package at.asitplus.signum.dsl

open class InMemorySignerConfiguration: DSL.Data() {
    /** Whether the request requires a signer that also supports ECDH key agreement. */
    var keyAgreement: Boolean = false
}
val InMemorySignerConfiguration.jvm get() =
    childOrDefault("JVM", ::JVMEphemeralConfiguration)
class EphemeralSignerConfiguration: InMemorySignerConfiguration() {
    val _algSpecific = subclassOf<AlgorithmSpecific>("ALG_SPECIFIC_CONFIG")
    abstract class AlgorithmSpecific : DSL.Data()
}
