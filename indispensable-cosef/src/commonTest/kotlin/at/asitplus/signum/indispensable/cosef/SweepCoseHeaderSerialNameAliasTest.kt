// Target: module indispensable-cosef, source set commonTest
// Path:   indispensable-cosef/src/commonTest/kotlin/at/asitplus/signum/indispensable/cosef/SweepCoseHeaderSerialNameAliasTest.kt
//
// Finding: a header parameter's serial name (a text key) aliases its integer label. Bucket validation compares
// Numeric(16) and Text("typ") as different labels, but kotlinx maps both to the same element, last one wins, and the
// union is decoded protected-first. So an unprotected text key silently replaces a protected parameter in `header`,
// while `unprotectedLabels` still says the parameter is protected and the signature still verifies.
package at.asitplus.signum.indispensable.cosef

import io.kotest.matchers.shouldNotBe
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import kotlinx.serialization.SerializationException

private class AliasCase(val name: String, val protected: String, val unprotected: String)

/**
 * A protected parameter under its integer label and the same parameter under the serial name of its
 * [TestCoseHeader] element in the unprotected bucket.
 */
private val aliasCases = listOf(
    // protected {1: -7, 16: "a"}, unprotected {"typ": "b"}
    AliasCase("typ (16), aliased by \"typ\"", "A2" + "0126" + "106161", "A1" + "63747970" + "6162"),
    // protected {1: -7}, unprotected {"alg": -35}
    AliasCase("alg (1), aliased by \"alg\"", "A1" + "0126", "A1" + "63616C67" + "3822"),
    // protected {1: -7, 4: h'01'}, unprotected {"kid": h'02'}
    AliasCase("kid (4), aliased by \"kid\"", "A2" + "0126" + "044101", "A1" + "636B6964" + "4102"),
    // protected {1: -7, 15: {2: "alice"}}, unprotected {"CWT Claims": {2: "admin"}}
    AliasCase(
        "CWT Claims (15), aliased by \"CWT Claims\"",
        "A2" + "0126" + "0F" + "A1" + "02" + "65616C696365",
        "A1" + "6A43575420436C61696D73" + "A1" + "02" + "6561646D696E",
    ),
)

/** {"typ": "forged"} */
private const val FORGED_TYP_UNPROTECTED = "A1" + "63747970" + "66666F72676564"

private suspend fun signedWithProtectedTyp() =
    fakeRs256CoseSigner().sign1(TestCoseHeader(algorithm = CoseAlgorithm.Signature.RS256, type = "signed"), CONTENT)

/** The signed message with an unprotected `{"typ": "forged"}` added: no signed byte changes. */
private suspend fun forgedBytes(): ByteArray {
    val raw = signedWithProtectedTyp().raw
    return CoseSign1.Raw(
        raw.plainProtectedHeader,
        CborRaw.deserialize(FORGED_TYP_UNPROTECTED.hexBytes()),
        raw.plainPayload,
        raw.plainSignature,
    ).encodeToByteArray()
}

val SweepCoseHeaderSerialNameAliasTest by matrixSuite {

    data("a protected parameter", aliasCases, nameFn = { it.name }) - { case ->
        "is not overridden by its serial name in the unprotected bucket: the buckets are rejected" {
            shouldThrow<SerializationException> {
                CoseHeaderWrapped.fromParts(
                    TestCoseHeader.serializer(),
                    case.protected.hexBytes(),
                    CborRaw.deserialize(case.unprotected.hexBytes()),
                )
            }
        }
    }

    "a COSE_Sign1 with a protected typ and an unprotected \"typ\" added after signing" - {
        // Precondition, passes today: adding an unprotected entry does not change what the signature covers.
        "keeps the signature input of the signed message" {
            CoseSign1.Raw(forgedBytes()).signatureInput()
                .contentEquals(signedWithProtectedTyp().signatureInput()) shouldBe true
        }
        "never reports the unprotected value as the typ" {
            val decoded = catchingUnwrapped { CoseSign1<TestCoseHeader, ByteArray>(forgedBytes()) }.getOrNull()
            decoded?.header?.type shouldNotBe "forged"
        }
        "fails to decode instead of reporting the unprotected value as the protected typ" {
            shouldThrow<SerializationException> { CoseSign1<TestCoseHeader, ByteArray>(forgedBytes()) }
        }
    }
}
