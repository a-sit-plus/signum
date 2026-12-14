// Target: module indispensable-cosef, source set commonTest
// Path:   indispensable-cosef/src/commonTest/kotlin/at/asitplus/signum/indispensable/cosef/SweepCoseSignSignerAlgorithmTest.kt
//
// Finding: CoseSign.Raw.typed's KDoc (CoseSign.kt:260-263) promises a SerializationException when "body and signature
// buckets share a parameter", but typed() (CoseSign.kt:265-277) never compares the layers. The existing regression
// test (CoseMessageDecodingFailuresTest: "a COSE_Sign whose body and signature share a parameter is rejected") passes
// only because its signature is the empty byte string, which ES256 cannot decode. In addition, a COSE_Signature
// without an alg of its own takes the body's alg, even from the body's *unprotected* bucket (CoseSign.kt:62-64), so an
// unauthenticated value selects the signature algorithm.
package at.asitplus.signum.indispensable.cosef

import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import kotlinx.serialization.SerializationException

/**
 * body protected {1: -257}, body unprotected {}, payload h'00',
 * one signature: protected {1: -257}, unprotected {}, signature 'bar' (a well-formed RS256 value)
 */
private const val SHARED_ALG_WITH_VALID_SIGNATURE_VALUE =
    "84" + "45A101390100" + "A0" + "4100" + "81" + "83" + "45A101390100" + "A0" + "43626172"

/**
 * body protected h'', body unprotected {1: -257}, payload h'00',
 * one signature: protected h'', unprotected {}, signature 'bar'
 */
private const val SIGNATURE_WITHOUT_ALG_BODY_ALG_UNPROTECTED =
    "84" + "40" + "A101390100" + "4100" + "81" + "83" + "40" + "A0" + "43626172"

val SweepCoseSignSignerAlgorithmTest by matrixSuite {

    "a COSE_Sign whose body and signature share a parameter is rejected even with a well-formed signature value" {
        shouldThrow<SerializationException> {
            CoseSign<TestCoseHeader, TestCoseHeader, ByteArray>(SHARED_ALG_WITH_VALID_SIGNATURE_VALUE.hexBytes())
        }
    }

    "a COSE_Signature without an alg does not take the alg of the body's unprotected bucket" {
        shouldThrow<SerializationException> {
            CoseSign<TestCoseHeader, TestCoseHeader, ByteArray>(SIGNATURE_WITHOUT_ALG_BODY_ALG_UNPROTECTED.hexBytes())
        }
    }
}
