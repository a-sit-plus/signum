@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.CborWriter
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.sign.RsaSignature
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.cbor.ByteString
import kotlinx.serialization.cbor.CborLabel
import kotlin.reflect.KClass

/*
 * Principle: decoding a received COSE message fails with a SerializationException, the original exception as its
 * cause; no IllegalArgumentException, NoSuchElementException, ClassCastException or IndexOutOfBoundsException escapes.
 * Missing semantics (an algorithm no provider claims) stay UnsupportedCryptoExceptions.
 */

/** A header model with the parameters these tests need. */
@Serializable
private data class MessageHeader(
    @CborLabel(1) override val algorithm: CoseAlgorithm? = null,
    @CborLabel(16) override val type: CoseContentType? = null,
) : CoseHeader

/** A header model whose defaults claim parameters that need not be on the wire. */
@Serializable
private data class DefaultAlgorithmHeader(@CborLabel(1) override val algorithm: CoseAlgorithm? = CoseAlgorithm.Signature.ES256) : CoseHeader

@Serializable
private class DefaultKidHeader(@CborLabel(4) @ByteString override val keyId: ByteArray? = byteArrayOf(1)) : CoseHeader

@Serializable
private data class DefaultCritHeader(
    @CborLabel(2) override val crit: List<CoseIdentifier>? = listOf(CoseIdentifier.Numeric(16)),
) : CoseHeader

/** The exceptions a header or payload model may throw while it is decoded, by the name a model reads from the wire. */
private class Failure(val name: String, val type: KClass<out Throwable>, val create: () -> Throwable)

private val foreignFailures = listOf(
    Failure("IllegalArgumentException", IllegalArgumentException::class) { IllegalArgumentException("model") },
    Failure("IllegalStateException", IllegalStateException::class) { IllegalStateException("model") },
    Failure("NoSuchElementException", NoSuchElementException::class) { NoSuchElementException("model") },
    Failure("ClassCastException", ClassCastException::class) { ClassCastException("model") },
    Failure("IndexOutOfBoundsException", IndexOutOfBoundsException::class) { IndexOutOfBoundsException("model") },
)

private fun throwFailureNamed(name: String?) {
    foreignFailures.firstOrNull { it.name == name }?.let { throw it.create() }
    if (name == "UnsupportedCryptoException") throw UnsupportedCryptoException("model")
}

/** A header model that throws the failure named by its `typ` (label 16) parameter. */
@Serializable
private data class ThrowingHeader(@CborLabel(16) override val type: CoseContentType? = null) : CoseHeader {
    init { throwFailureNamed((type as? CoseContentType.MediaType)?.value) }
}

/** A payload model that throws the failure named by its [kind]. */
@Serializable
private data class ThrowingPayload(val kind: String) {
    init { throwFailureNamed(kind) }
}

/** The shape of [ThrowingPayload], to encode one that throws. */
@Serializable
private data class PayloadShape(val kind: String)

/** A protected and an unprotected bucket that violate RFC 9052 Section 3. */
private class MalformedBuckets(val name: String, val protected: String, val unprotected: String = "A0")

private val malformedBuckets = listOf(
    MalformedBuckets("a label twice in the protected bucket", "A2012601390100"),
    MalformedBuckets("an unknown label twice in the unprotected bucket", "A0", "A23A00010000013A0001000002"),
    MalformedBuckets("a label in both buckets", "A13A0001000001", "A13A0001000002"),
    MalformedBuckets("crit in the unprotected bucket", "A0", "A1028110"),
    MalformedBuckets("an empty crit", "A10280"),
    MalformedBuckets("crit referring to a missing parameter", "A102813A00010000"),
    MalformedBuckets("crit referring to an unprotected parameter", "A102813A00010000", "A13A0001000001"),
    MalformedBuckets("crit referring to itself", "A1028102"),
    MalformedBuckets("crit with a duplicate", "A202821010106178"),
    MalformedBuckets("both IV and Partial IV", "A1054101", "A1064101"),
)

/** A `COSE_Sign1` with the buckets [protected] and [unprotected], an empty payload and an empty signature. */
private fun sign1(protected: String, unprotected: String = "A0", payload: ByteArray = byteArrayOf()): ByteArray =
    byteArrayOf(0x84.toByte()) + CborWriter.byteString(protected.hexBytes()) + unprotected.hexBytes() +
            CborWriter.byteString(payload) + CborWriter.byteString(byteArrayOf())

@Suppress("UNCHECKED_CAST")
private val defaultClaimingHeaders = listOf(
    "an algorithm" to DefaultAlgorithmHeader.serializer(),
    "a key ID" to DefaultKidHeader.serializer(),
    "crit" to DefaultCritHeader.serializer(),
) as List<Pair<String, KSerializer<CoseHeader>>>


/** A CBOR text string (major type 3), preferred encoding. */
private fun cborText(value: String): ByteArray =
    value.encodeToByteArray().let { CborWriter.head(3, it.size.toULong()) + it }

val CoseMessageDecodingFailuresTest by matrixSuite {

    "COSE.getSignature" - {
        "follows josef's parameter order and decodes a signature" {
            COSE.getSignature(CoseAlgorithm.Signature.RS256, "bar".encodeToByteArray()) shouldBe
                    RsaSignature("bar".encodeToByteArray())
        }
    }

    "a typed signature view" - {
        "of a COSE_Sign1 with a MAC algorithm is rejected with SerializationException" {
            shouldThrow<SerializationException> { CoseSign1<MessageHeader, ByteArray>(sign1("A10105")) }
        }
        "of a COSE_Sign1 without an algorithm is rejected with SerializationException" {
            shouldThrow<SerializationException> { CoseSign1<MessageHeader, ByteArray>(sign1("A0")) }
        }
        "of a COSE_Sign whose signature and body lack an algorithm is rejected with SerializationException" {
            shouldThrow<SerializationException> { CoseSign<MessageHeader, MessageHeader, ByteArray>("8440A040818340A040".hexBytes()) }
        }
        "of a COSE_Sign whose signature lacks an algorithm takes the algorithm of the body's protected bucket" {
            // body {1: -257 (RS256)} protected, signature without parameters
            CoseSign<MessageHeader, MessageHeader, ByteArray>("8445A101390100A040818340A043626172".hexBytes())
                .signatures.single() shouldBe RsaSignature("bar".encodeToByteArray())
        }
        "of a COSE_Sign whose signature lacks an algorithm ignores the body's unprotected algorithm" {
            // body {1: -257 (RS256)} unprotected, which no signature covers; signature without parameters
            shouldThrow<SerializationException> {
                CoseSign<MessageHeader, MessageHeader, ByteArray>("8440A10139010040818340A043626172".hexBytes())
            }
        }
    }

    "a COSE_Sign without signatures" - {
        // [h'', {}, h'', []], RFC 9052 Section 4.1 requires at least one COSE_Signature
        val bytes = "8440A04080".hexBytes()
        "is rejected by Raw(bytes) with SerializationException" {
            shouldThrow<SerializationException> { CoseSign.Raw(bytes) }
        }
        "is rejected by the Raw serializer under coseCompliantSerializer with SerializationException" {
            shouldThrow<SerializationException> { coseCompliantSerializer.decodeFromByteArray(CoseSign.Raw.serializer(), bytes) }
        }
        "is rejected by the typed constructor with SerializationException" {
            shouldThrow<SerializationException> { CoseSign<MessageHeader, MessageHeader, ByteArray>(bytes) }
        }
        "is rejected when tagged with 98 with SerializationException" {
            shouldThrow<SerializationException> { CoseSign.Raw("D862".hexBytes() + bytes) }
        }
    }

    "a COSE_Sign whose body and signature share a parameter decodes, as they are separate layers" {
        // body {1: -257 (RS256)} protected, signature {1: -257} protected with the signature "bar"
        CoseSign<MessageHeader, MessageHeader, ByteArray>("8445A101390100A040818345A101390100A043626172".hexBytes())
            .signatures.single() shouldBe RsaSignature("bar".encodeToByteArray())
    }

    data("header buckets with", malformedBuckets, nameFn = { it.name }) - { buckets ->
        "are rejected by CoseHeaderWrapped.fromParts with SerializationException" {
            shouldThrow<SerializationException> {
                CoseHeaderWrapped.fromParts(
                    MessageHeader.serializer(), buckets.protected.hexBytes(), CborRaw.deserialize(buckets.unprotected.hexBytes())
                )
            }
        }
        "are rejected by a typed COSE_Mac0 with SerializationException" {
            shouldThrow<SerializationException> { CoseMac0<MessageHeader, ByteArray>(sign1(buckets.protected, buckets.unprotected)) }
        }
    }

    "a header model whose default claims" - {
        data(defaultClaimingHeaders, nameFn = { "${it.first} absent on the wire is rejected with SerializationException" }) test { (_, serializer) ->
            // The parameter is absent on the wire, so the decoded model claims more than the message says.
            shouldThrow<SerializationException> {
                CoseHeaderWrapped.fromParts(serializer, byteArrayOf(), CborRaw.deserialize("A0".hexBytes()))
            }
        }
    }

    "a header model that throws while it is decoded" - {
        data(foreignFailures, nameFn = { it.name }) - { failure ->
            // {16: "<name>"}
            val protected = CborWriter.map(listOf(byteArrayOf(0x10) to cborText(failure.name))).hex()
            "fails with SerializationException caused by it in CoseHeaderWrapped.fromParts" {
                val thrown = shouldThrow<SerializationException> {
                    CoseHeaderWrapped.fromParts(ThrowingHeader.serializer(), protected.hexBytes(), CborRaw.deserialize("A0".hexBytes()))
                }
                thrown.cause!!::class shouldBe failure.type
            }
            "fails with SerializationException caused by it in a typed COSE_Mac0" {
                val thrown = shouldThrow<SerializationException> { CoseMac0<ThrowingHeader, ByteArray>(sign1(protected)) }
                thrown.cause!!::class shouldBe failure.type
            }
        }
        "passes an UnsupportedCryptoException unchanged" {
            val protected = CborWriter.map(listOf(byteArrayOf(0x10) to cborText("UnsupportedCryptoException")))
            shouldThrow<UnsupportedCryptoException> {
                CoseHeaderWrapped.fromParts(ThrowingHeader.serializer(), protected, CborRaw.deserialize("A0".hexBytes()))
            }
        }
    }

    "a payload model that throws while it is decoded" - {
        data(foreignFailures, nameFn = { it.name }) - { failure ->
            val payload = encodePayload(PayloadShape(failure.name), PayloadShape.serializer())
            val bytes = sign1("A0", payload = payload)
            "fails with SerializationException caused by it in Raw.getPayload" {
                val thrown = shouldThrow<SerializationException> { CoseSign1.Raw(bytes).getPayload(ThrowingPayload.serializer()) }
                thrown.cause!!::class shouldBe failure.type
            }
            "fails with SerializationException caused by it in a typed COSE_Mac0" {
                val thrown = shouldThrow<SerializationException> { CoseMac0<MessageHeader, ThrowingPayload>(bytes) }
                thrown.cause!!::class shouldBe failure.type
            }
        }
        "passes an UnsupportedCryptoException unchanged" {
            val payload = encodePayload(PayloadShape("UnsupportedCryptoException"), PayloadShape.serializer())
            shouldThrow<UnsupportedCryptoException> {
                CoseSign1.Raw(sign1("A0", payload = payload)).getPayload(ThrowingPayload.serializer())
            }
        }
    }
}
