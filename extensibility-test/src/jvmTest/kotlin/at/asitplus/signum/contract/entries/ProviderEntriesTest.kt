package at.asitplus.signum.contract.entries

import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.digest.Asn1DigestAlgorithmProvider
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.installIndispensable
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.indispensable.sign.Asn1SignatureAlgorithmProvider
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.test.isolatedScenario
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.collections.shouldNotBeEmpty

/**
 * Provider-backed `entries` collect the values of every registered provider, not only Signum's own. Each scenario runs
 * with a fresh registry (see [isolatedScenario]), registers several providers from outside Signum and checks the
 * resulting `entries` exactly, order included: later registrations come first, the built-ins last.
 */
val ProviderEntriesTest by matrixSuite {
    data(ProviderEntriesScenarios.families, nameFn = { it }) - { family ->
        fun scenario(name: String) = isolatedScenario(ProviderEntriesScenarios::class.java, name, family)

        "list every external provider's values before the built-ins, latest registration first" { scenario("chain") }
        "skip a provider that fails while listing its values" { scenario("failingSkipped") }
        "list a value contributed by two providers once" { scenario("duplicateOnce") }
    }
}

internal object ProviderEntriesScenarios {
    val families = listOf(SignatureAlgorithms.name, Digests.name)

    private fun family(name: String): Family<*> = listOf(SignatureAlgorithms, Digests).single { it.name == name }

    @JvmStatic fun chain(family: String) = family(family).chain()
    @JvmStatic fun failingSkipped(family: String) = family(family).failingSkipped()
    @JvmStatic fun duplicateOnce(family: String) = family(family).duplicateOnce()
}

/** A provider-backed enumeration, seen from a third party that registers its own providers. */
private abstract class Family<T : Any>(val name: String) {
    abstract val entries: Set<T>
    abstract fun value(id: String): T
    abstract fun register(values: List<T>)
    abstract fun registerFailing()

    /** Reads `entries` before any external registration, so every scenario also covers late registration. */
    private fun builtIns(): List<T> {
        Signum.installIndispensable()
        return entries.toList().also { it.shouldNotBeEmpty() }
    }

    fun chain() {
        val builtIns = builtIns()
        val first = value("first")
        val second = value("second")
        register(listOf(first))
        register(listOf(second))
        entries.toList() shouldContainExactly listOf(second, first) + builtIns
    }

    fun failingSkipped() {
        val builtIns = builtIns()
        val first = value("first")
        val second = value("second")
        register(listOf(first))
        registerFailing()
        register(listOf(second))
        entries.toList() shouldContainExactly listOf(second, first) + builtIns
    }

    fun duplicateOnce() {
        val builtIns = builtIns()
        val shared = value("shared")
        val own = value("own")
        register(listOf(shared))
        register(listOf(shared, own))
        entries.toList() shouldContainExactly listOf(shared, own) + builtIns
    }
}

private data class ExternalSignatureAlgorithm(val id: String) : SignatureAlgorithm {
    override val sourceRepresentation get() = SourceRepresentationStorage()
}

private class ListingSignatureProvider(private val values: List<SignatureAlgorithm>) : Asn1SignatureAlgorithmProvider {
    override val knownAlgorithms get() = values
    override fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier): SignatureAlgorithm? = null
}

private object FailingSignatureProvider : Asn1SignatureAlgorithmProvider {
    override val knownAlgorithms: Iterable<SignatureAlgorithm>
        get() = throw UnsupportedCryptoException("provider unavailable")
    override fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier): SignatureAlgorithm? = null
}

private object SignatureAlgorithms : Family<SignatureAlgorithm>("signature algorithms") {
    override val entries get() = SignatureAlgorithm.entries
    override fun value(id: String): SignatureAlgorithm = ExternalSignatureAlgorithm(id)
    override fun register(values: List<SignatureAlgorithm>) =
        ServiceLoader.register<Asn1SignatureAlgorithmProvider>(ListingSignatureProvider(values))
    override fun registerFailing() = ServiceLoader.register<Asn1SignatureAlgorithmProvider>(FailingSignatureProvider)
}

private data class ExternalDigest(val id: String) : Digest {
    override val sourceRepresentation get() = SourceRepresentationStorage()
    override val name get() = "EXTERNAL-$id"
    override val inputBlockSize get() = 8.bit
    override val outputLength get() = 8.bit
}

private class ListingDigestProvider(private val values: List<Digest>) : Asn1DigestAlgorithmProvider {
    override val knownAlgorithms get() = values
    override fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier): Digest? = null
}

private object FailingDigestProvider : Asn1DigestAlgorithmProvider {
    override val knownAlgorithms: Iterable<Digest>
        get() = throw UnsupportedCryptoException("provider unavailable")
    override fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier): Digest? = null
}

private object Digests : Family<Digest>("digests") {
    override val entries get() = Digest.entries
    override fun value(id: String): Digest = ExternalDigest(id)
    override fun register(values: List<Digest>) =
        ServiceLoader.register<Asn1DigestAlgorithmProvider>(ListingDigestProvider(values))
    override fun registerFailing() = ServiceLoader.register<Asn1DigestAlgorithmProvider>(FailingDigestProvider)
}
