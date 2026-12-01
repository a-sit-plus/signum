package at.asitplus.signum.indispensable.mac

import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.WithSourceRepresentation
import at.asitplus.signum.indispensable.installIndispensable
import at.asitplus.signum.indispensable.misc.BitLength
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.indispensable.misc.ConsumptionGuardedSequence
import at.asitplus.signum.indispensable.misc.attempt

/** A message authentication code algorithm. */
interface MessageAuthenticationCode : WithSourceRepresentation {
    /** output size of MAC */
    val outputLength: BitLength

    @ConsistentCopyVisibility
    data class Truncated
    internal constructor(val inner: MessageAuthenticationCode, override val outputLength: BitLength)
        : MessageAuthenticationCode
    {
        override fun toString() = "$inner (truncated to $outputLength)"
        override val sourceRepresentation = SourceRepresentationStorage()
    }

    fun truncatedTo(length: BitLength): MessageAuthenticationCode = when {
        this is Truncated -> this.inner.truncatedTo(length)
        else -> when {
            length <= 0.bit -> throw IllegalArgumentException("Cannot truncate to $outputLength <= 0")
            length < this.outputLength -> Truncated(this, length)
            length == this.outputLength -> this
            else -> throw IllegalArgumentException("Cannot truncate $this to $outputLength bits (its own output length is only ${this.outputLength} bits")
        }
    }

    @OptIn(SignumInternals::class)
    class Unknown internal constructor(
        source: X509AlgorithmIdentifier,
        lookupResult: UnsupportedCryptoException,
    ) : MessageAuthenticationCode, ServiceLoader.UnknownShim(source, lookupResult) {
        override val outputLength: BitLength get() = fails
    }


    companion object {
        init { Signum.installIndispensable() }
    }
}

/**
 * Computes this MAC over the concatenation of [msg] using [key], as determined by the loaded
 * [MessageAuthenticationCodeOperationProvider]s.
 *
 * [msg] is iterated at most once. If the provider that started reading it fails or declines,
 * [at.asitplus.signum.ProviderOperationFailed] is thrown and no other provider is consulted.
 * @throws UnsupportedCryptoException if no provider supports this MAC
 * @throws at.asitplus.signum.ProviderOperationFailed if the selected provider fails
 */
suspend fun MessageAuthenticationCode.mac(key: ByteArray, msg: Sequence<ByteArray>): ByteArray {
    val guarded = ConsumptionGuardedSequence(msg)
    return ServiceLoader.load<MessageAuthenticationCodeOperationProvider>().getSuspending(this@mac) { mac ->
        guarded.attempt("MAC computation", this) { doMAC(mac, key, guarded) }
    }
}
/** Computes this MAC over [msg] using [key]. */
suspend fun MessageAuthenticationCode.mac(key: ByteArray, msg: ByteArray) = mac(key, sequenceOf(msg))
/** Computes this MAC over the concatenation of [msg] using [key]. */
suspend fun MessageAuthenticationCode.mac(key: ByteArray, msg: Iterable<ByteArray>) = mac(key, msg.asSequence())
/** Computes the MAC of `algorithm` over the concatenation of [msg] using [key]. */
suspend fun SpecializedMessageAuthenticationCode.mac(key: ByteArray, msg: Sequence<ByteArray>) = algorithm.mac(key, msg)
/** Computes the MAC of `algorithm` over [msg] using [key]. */
suspend fun SpecializedMessageAuthenticationCode.mac(key: ByteArray, msg: ByteArray) = algorithm.mac(key, sequenceOf(msg))
/** Computes the MAC of `algorithm` over the concatenation of [msg] using [key]. */
suspend fun SpecializedMessageAuthenticationCode.mac(key: ByteArray, msg: Iterable<ByteArray>) = algorithm.mac(key, msg.asSequence())

/** Implemented by types that wrap a [MessageAuthenticationCode] in `algorithm`. */
interface SpecializedMessageAuthenticationCode {
    val algorithm: MessageAuthenticationCode
}

// @Service
/** Provider contract for converting [MessageAuthenticationCode]s to and from their `AlgorithmIdentifier` form. */
interface Asn1MACAlgorithmProvider {
    /** Return the ASN.1 representation, or null if this provider does not support the value. */
    fun encodeToAsn1(value: MessageAuthenticationCode): X509AlgorithmIdentifier? = null

    /** Parse a [MessageAuthenticationCode] from its [X509AlgorithmIdentifier] form */
    fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier): MessageAuthenticationCode?
}

// @Service
/** Provider contract for computing message authentication codes. */
interface MessageAuthenticationCodeOperationProvider {
    /**
     * If the [mac] is recognized, perform the MAC operation with the given [key] and [message]; otherwise, return
     * `null` or throw [UnsupportedCryptoException].
     *
     * [message] may be one-shot or stream-backed, so it is offered to one provider only: a provider must decline
     * **before** obtaining its iterator. A decline after that fails the whole call with
     * [at.asitplus.signum.ProviderOperationFailed]; the message is never passed on to another provider.
     */
    suspend fun doMAC(mac: MessageAuthenticationCode, key: ByteArray, message: Sequence<ByteArray>): ByteArray?
}
