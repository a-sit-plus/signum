package at.asitplus.signum.examples.migration

import at.asitplus.awesn1.KnownOIDs
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.encoding.decodeToUInt
import at.asitplus.awesn1.encoding.encodeToAsn1Primitive
import at.asitplus.awesn1.shake256len
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.Asn1DigestAlgorithmProvider
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.misc.BitLength
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.testballoon.matrix.*
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.property.Arb
import io.kotest.property.arbitrary.uInt

// --8<-- [start:migration-shake]
/* (1)! */ class Shake256(override val outputLength: BitLength) : Digest {
        init { require(outputLength.bits > 0u) { "SHAKE256 needs a positive output length" } }

        override val name get() = "SHAKE256-${outputLength.bits}"
    /* (2)! */ override val inputBlockSize get() = 1088.bit
        override val sourceRepresentation = SourceRepresentationStorage()

    /* (3)! */ override fun equals(other: Any?) = other is Shake256 && outputLength == other.outputLength
        override fun hashCode() = outputLength.hashCode()
        override fun toString() = name
    }

/* (4)! */ object Shake256Asn1 : Asn1DigestAlgorithmProvider {
    /* (5)! */ override fun encodeToAsn1(value: Digest) = (value as? Shake256)?.let {
            X509AlgorithmIdentifier(KnownOIDs.shake256len, it.outputLength.bits.encodeToAsn1Primitive())
        }

        override fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier) =
            if (algorithmIdentifier.oid != KnownOIDs.shake256len) null
            else Shake256(requireNotNull(algorithmIdentifier.parameters).asPrimitive().decodeToUInt().bit)
    }

    private val shake256 by lazy { ServiceLoader.register<Asn1DigestAlgorithmProvider>(Shake256Asn1) }

/* (6)! */ fun Signum.registerShake256() { shake256 }
// --8<-- [end:migration-shake]

val ShakeCounterexample by matrixSuite {
    Signum.registerShake256()

    "A received id-shake256-len identifier" - {
        val received = Shake256(384.bit).asn1.toDer()

        "decodes to the SHAKE256 output length it carries" {
            // --8<-- [start:migration-shake-decode]
        /* (1)! */ val digest = Digest.fromAsn1(received)
        /* (2)! */ val label = when (digest) {
                is WellKnownDigest -> "built-in ${digest.name}"
                is Shake256 -> "SHAKE256 with ${digest.outputLength.bits} bits of output"
                else -> "another provider's ${digest.name}"
            }
            // --8<-- [end:migration-shake-decode]
            digest shouldBe Shake256(384.bit)
            label shouldBe "SHAKE256 with 384 bits of output"
        }

        "differs from SHAKE256 with another output length" {
            Digest.fromAsn1(received) shouldNotBe Shake256(256.bit)
        }

        "re-encodes to the received DER" {
            Digest.fromAsn1(received).asn1.toDer() shouldBe received
        }
    }

    property("every output length is a digest of its own that survives a round trip", Arb.uInt(1u..UInt.MAX_VALUE),
        iterations = 256, nameFn = { index, bits -> "$index: $bits bits" }) test { bits ->
        Digest.fromAsn1(Shake256(bits.bit).asn1.toDer()) shouldBe Shake256(bits.bit)
    }
}
