// Target: module indispensable-cosef, source set commonTest
// Path:   indispensable-cosef/src/commonTest/kotlin/at/asitplus/signum/indispensable/cosef/SweepCoseDuplicateMapKeyTest.kt
//
// Finding: maps decoded into @Serializable classes through coseCompliantSerializer (payloads, CWT claim sets, header
// parameter values such as CWT Claims) accept a key twice, or a label and the element's serial name together, and the
// last one wins. Only the top level of the header buckets is checked for duplicates. RFC 8949 Section 5.6 calls such
// maps invalid; other COSE/CWT stacks read the first value or reject, so the same signed bytes mean different claims.
package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import kotlinx.serialization.SerializationException

private class DuplicateCase(val name: String, val hex: String)

private val duplicateClaims = listOf(
    // {2: "a", 2: "b"}
    DuplicateCase("sub (2) twice", "A2" + "026161" + "026162"),
    // {2: "a", "sub": "b"}
    DuplicateCase("sub as label 2 and as serial name \"sub\"", "A2" + "026161" + "63737562" + "6162"),
)

val SweepCoseDuplicateMapKeyTest by matrixSuite {

    data("a CWT claim set with", duplicateClaims, nameFn = { it.name }) - { case ->
        "is rejected when decoded on its own" {
            shouldThrow<SerializationException> {
                coseCompliantSerializer.decodeFromByteArray(TestCwtClaims.serializer(), case.hex.hexBytes())
            }
        }
        "is rejected as the CWT Claims value (15) of a protected header" {
            shouldThrow<SerializationException> {
                CoseHeaderWrapped.fromParts(
                    TestCoseHeader.serializer(),
                    ("A2" + "0126" + "0F" + case.hex).hexBytes(),
                    CborRaw.deserialize("A0".hexBytes()),
                )
            }
        }
    }
}
