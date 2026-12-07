package at.asitplus.signum.indispensable.cosef

import at.asitplus.testballoon.matrix.*
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.property.Arb
import io.kotest.property.arbitrary.byte
import io.kotest.property.arbitrary.byteArray
import io.kotest.property.arbitrary.int

/** Signs a payload made from the given bytes. */
private class PayloadKind(val name: String, val sign: suspend (ByteArray) -> CoseSign1<*, *>)

private val payloadKinds = listOf(
    PayloadKind("a byte array payload") { bytes -> fakeRs256CoseSigner().sign1(RS256_HEADER, bytes) },
    PayloadKind("a data class payload") { bytes -> fakeRs256CoseSigner().sign1(RS256_HEADER, DataClass(bytes.hex())) },
)

val CoseEqualsTest by matrixSuite {
    data("COSE_Sign1 with", payloadKinds, nameFn = { it.name }) - { kind ->
        property("is equal, with an equal hash code, when signed from an equal payload",
            Arb.byteArray(length = Arb.int(0, 10), content = Arb.byte()), iterations = 64) test { bytes ->
            val first = kind.sign(bytes)
            val second = kind.sign(bytes.copyOf())
            first shouldBe second
            first.hashCode() shouldBe second.hashCode()
        }

        property("differs when signed from a different payload",
            Arb.byteArray(length = Arb.int(0, 10), content = Arb.byte()), iterations = 64) test { bytes ->
            kind.sign(bytes) shouldNotBe kind.sign(bytes.reversedArray() + bytes + byteArrayOf(1, 3, 5))
        }
    }
}
